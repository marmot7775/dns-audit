"""
Result Transformer
==================
Converts raw audit module outputs into the uniform card format
expected by the frontend.

Each card looks like:
{
    "name": "DMARC",
    "status": "pass" | "warn" | "fail",
    "pill_label": optional override for the status pill text,
    "verdict": "one-line summary for the collapsed card header",
    "record": "the raw DNS record string (shown in monospace block)",
    "configured": True | False,  # this protocol has something published, decided
        # from the check result rather than from pill_label text
        # (see build_executive_summary's Protocol Coverage metric)
    "explanation": "HTML-safe plain-English explanation",
    "details": [
        {"type": "error|warning|info|good", "text": "..."}
    ],
    "fix": "HTML-safe recommended action (shown in blue fix block)"
}
"""

import sendermap_adapter
import staged_path
from sendermap_adapter import dkim_key_provider
import re
from typing import Any, Dict, List, Optional, Tuple
from datetime import datetime, timezone
from html import escape as _e

from dkim_formatter import (MAX_RSA_VERIFY_BITS, analyze_dkim_key_strength,
                            dkim_record_problems, dkim_reserved_for_tls_reports,
                            parse_dkim_tags)
from spf_recursive import (is_broad_range, lookup_count_text, lookup_ratio_text,
                           spf_lookup_band)
import plan_records
from plan_records import dkim_selector_records
from dmarc_tree_walk import _psl_org_domain, _tld_extract
from dkim_formatter import dkim_key_usable

# The tags RFC 9989 removed from DMARC (Appendix C.5.2). The one source for
# every reader: the validator, the readiness verdict, the plan rows, the
# record builder and the migration path. Each used to carry its own copy.
RFC9989_RETIRED_TAGS = ("pct", "rf", "ri")

# Doc 92: the status pill words. One vocabulary for the card pills, the
# default pills audit_engine fills in, and the PDF. "Pass", "Not checked"
# and "Not confirmed" are unchanged and stay literal where they are set.
PILL_PASS = "Pass"
PILL_WARN = "Could be stronger"
PILL_FAIL = "Needs fixing"
PILL_ABSENT = "Optional, not set up"
PILL_NOT_APPLICABLE = "Does not apply"
PILL_NULL_MX = "No mail, by design"


# ============================================================
# What each check is
# ============================================================
# Doc 67: a reader who knows DNS and not email met twelve cards that named a
# protocol, a status and a finding, and never said what the protocol was.
# These lines are the answer, and they live here rather than in app.js so the
# page and the PDF cannot drift. Two sentences each: what the thing is, then
# what it does for the reader. A check missing from this dict renders no line
# and no label rather than an empty one.

WHAT_THIS_IS = {
    "DMARC": (
        "Tells mail servers that receive your mail what to do with a message "
        "that claims to be from your domain but fails authentication. Without "
        "it, every receiver decides on its own, and you get no report of who "
        "is sending as you."
    ),
    "SPF": (
        "A DNS record listing the servers allowed to send mail for your "
        "domain. A receiver compares the server that delivered a message "
        "against that list."
    ),
    "DKIM": (
        "A signature added to every message you send, checked against a key "
        "you publish in DNS. It proves the message came from your domain and "
        "was not altered on the way."
    ),
    "MX Records": (
        "The servers that accept mail addressed to your domain. Mail to you "
        "is delivered to whatever these name, in priority order."
    ),
    "Nameservers": (
        "The servers that answer every DNS question about your domain, "
        "including the records on this page. If they disagree with each other "
        "or stop answering, your mail and your website stop resolving."
    ),
    "MTA-STS": (
        "A policy you publish telling sending servers to require TLS when "
        "they deliver to you, and to give up rather than fall back to "
        "plaintext. Without it, an attacker on the network can strip the "
        "encryption and read the mail."
    ),
    "TLS-RPT": (
        "An address you publish so senders can report failed TLS connections "
        "to your mail servers. It is how you find out that delivery is being "
        "downgraded or blocked."
    ),
    "DANE": (
        "Publishes your mail server's certificate fingerprint in "
        "DNSSEC-signed DNS, so a sending server can verify the certificate "
        "without trusting a certificate authority. It requires DNSSEC on your "
        "zone and it fails closed, so mail stops if the record and the "
        "certificate drift apart."
    ),
    "DNSSEC": (
        "Signs your DNS records so a resolver can tell the answer it got is "
        "the answer you published. It stops an attacker from forging DNS "
        "answers for your domain, and it is what DANE is built on."
    ),
    "CAA": (
        "A DNS record naming which certificate authorities may issue "
        "certificates for your domain. It does not affect mail; it limits who "
        "can get a certificate in your name."
    ),
    "BIMI": (
        "Shows your logo beside your mail in the clients that support it. It "
        "is branding, not security, and it requires DMARC at quarantine or "
        "reject first."
    ),
    "Certificate Transparency": (
        "Public logs of the certificates browsers trust. Reading them shows "
        "the certificates issued for your domain, including ones nobody at "
        "your company ordered."
    ),
}


# Doc 92: the card title a reader sees. The plain name comes first and the
# protocol stays in parentheses, so the term is still there to search for.
# `name` is unchanged: ids, tests and the frontend key on it.
PLAIN_NAMES = {
    "DMARC": "Spoofing policy (DMARC)",
    "SPF": "Approved senders (SPF)",
    "DKIM": "Email signatures (DKIM)",
    "MX Records": "Where your mail arrives (MX)",
    "Nameservers": "DNS servers (nameservers)",
    "MTA-STS": "Encryption for incoming mail (MTA-STS)",
    "TLS-RPT": "Encryption failure reports (TLS-RPT)",
    "BIMI": "Logo in inboxes (BIMI)",
    "DNSSEC": "Signed DNS answers (DNSSEC)",
    "CAA": "Who can issue your web certificates (CAA)",
    "DANE": "Mail server certificate check (DANE)",
    "Certificate Transparency": "Certificates issued for your domain (CT logs)",
}


def attach_what_this_is(checks: List[Dict]) -> List[Dict]:
    """Stamp every card with its WHAT_THIS_IS line and its plain_name, in place.

    Called once on the finished list so no individual transform_* function
    has to remember to do it. A name WHAT_THIS_IS does not carry gets no
    line. Every card gets a plain_name; a name PLAIN_NAMES does not carry
    falls back to the name itself.
    """
    for check in checks:
        name: Any = check.get("name")
        text = WHAT_THIS_IS.get(name)
        if text:
            check["what_this_is"] = text
        check["plain_name"] = PLAIN_NAMES.get(name, name or "")
    return checks



def _article_link(path: str, text: str) -> str:
    """Doc 86: the same anchor form as the RFC links, with a same-site path."""
    return f"<a href=\"{path}\" target=\"_blank\" rel=\"noopener\">{text}</a>"


# Doc 86: one sentence per finding, pointing at the article that answers it.
ARTICLE_SPF_LOOKUPS = (
    "How to get back under 10, and why flattening once by hand makes it worse, "
    "is in " + _article_link("/articles/spf-lookups", "the SPF lookup article") + "."
)
ARTICLE_P_REJECT = (
    _article_link("/articles/p-reject", "What to check before you publish p=reject")
    + " covers this requirement and how to confirm it from aggregate reports."
)
ARTICLE_DMARCBIS = (
    _article_link("/articles/dmarcbis", "What RFC 9989 changes for your DMARC record")
    + " explains this in full."
)
ARTICLE_DNSSEC = (
    _article_link("/articles/dnssec", "DNSSEC in 2026")
    + " covers what changed, what it protects against, and what a good deployment "
    "looks like."
)
ARTICLE_DANE = (
    _article_link("/articles/dane", "DANE for email in 2026")
    + " covers who runs it and what to do about it."
)
# On the APRF card in every state, web only: the card is informational, so
# the link is not tied to a finding the way the five above are.
ARTICLE_APRF = (
    _article_link("/articles/aprf", "What APRF inbox placement reports tell you, and what they don't")
    + " covers what the reports show and whether to publish a record."
)
ARTICLE_SENTENCES = (ARTICLE_SPF_LOOKUPS, ARTICLE_P_REJECT, ARTICLE_DMARCBIS,
                     ARTICLE_DNSSEC, ARTICLE_DANE)


def _without_article_link(text: str) -> str:
    """A detail's text minus its article sentence, for places that reuse the
    text outside the card (a fallback plan row must not change)."""
    for sentence in ARTICLE_SENTENCES:
        text = text.replace(" " + sentence, "")
    return text


# RFC 9989 sections 7.4 and 8: a domain at p=reject MUST NOT rely on SPF alone
# and MUST sign with DKIM. The audit cannot see which streams sign, only which
# keys it could find, so this is an info note and never a grade: a domain
# signing under a selector the probe did not guess would otherwise be marked
# down for nothing.
REJECT_DKIM_NOTE_TITLE = "DKIM required at p=reject"


def attach_reject_dkim_note(checks: List[Dict], raw_dkim: Optional[Dict],
                            non_mail: bool = False) -> List[Dict]:
    """Add the note to the DMARC card when the audited name's own record is
    p=reject and the DKIM lookup finished without finding a live key. In place.

    Skipped when DKIM was not in scope or did not complete (nothing was
    learned), on a domain that declares it sends no mail, where p=reject with
    no DKIM is the correct setup, and when the reject is inherited from a
    parent's record (Doc 83): the RFC rule binds the domain that publishes
    p=reject, and under relaxed alignment the subdomain's mail can pass on a
    signature from the parent's keys, which a probe of the subdomain never
    sees. Where the note fires it replaces the cross-check's SPF-only
    row, so the card says the gap once; at p=quarantine that row stays.
    """
    if non_mail or not raw_dkim:
        return checks
    if raw_dkim.get("status") == "unavailable" or raw_dkim.get("timed_out"):
        return checks
    # Not the card's status: "no key found by probing" is the card's Not
    # confirmed state, which is status "unavailable" on purpose.
    if not any(c.get("name") == "DKIM" for c in checks):
        return checks
    live, _ = _split_dkim_selectors(raw_dkim.get("found_selectors") or [])
    if live:
        return checks
    dmarc: Any = next((c for c in checks if c.get("name") == "DMARC"), None)
    tb = (dmarc or {}).get("tag_breakdown")
    if not tb or dmarc.get("effective_policy") != "reject" or dmarc.get("inherited_from"):
        return checks
    dmarc["details"] = [d for d in dmarc.get("details") or []
                        if d.get("xc") != "spf_only_path"]
    tb.setdefault("config_warnings", []).append({
        "level": "info",
        "title": REJECT_DKIM_NOTE_TITLE,
        "text": (
            "RFC 9989 sections 7.4 and 8 say a domain at p=reject MUST sign its mail "
            "with DKIM and MUST NOT rely on SPF alone, because forwarding breaks SPF "
            "and leaves a DKIM signature intact. This audit found no DKIM key at the "
            "selectors it looked up. That does not prove the domain is unsigned, "
            "because each sending service picks its own selector name. Your aggregate "
            "reports settle it: every source that sends as this domain should show an "
            "aligned DKIM pass. A source passing on SPF alone loses its forwarded mail. "
            + ARTICLE_P_REJECT
        ),
        # The text carries a link: renderers sanitize it instead of escaping it.
        "html": True,
        "tags": ["p"],
    })
    return checks

# ============================================================
# Status mapping helpers
# ============================================================

def _map_status(raw_status: str) -> str:
    """Map module statuses to frontend's pass/warn/fail."""
    mapping = {
        "ok": "pass",
        "pass": "pass",
        "good": "pass",
        "info": "pass",
        "warning": "warn",
        "warn": "warn",
        "error": "fail",
        "fail": "fail",
        "critical": "fail",
    }
    return mapping.get(raw_status.lower(), "warn")


def _lookup_unavailable_card(name: str, raw: Dict, subject: str, pill_label: str = "Not checked") -> Dict:
    """Card for a check whose DNS query never completed.

    NXDOMAIN and NoAnswer mean the record is absent and are reported as
    such. SERVFAIL, REFUSED and timeout mean nothing was learned, and the
    difference matters more here than anywhere else in the report: "you have
    no SPF record" and "we could not ask" lead to opposite actions, and the
    first one hands the operator a fix for a problem they may not have.

    Neither a pass nor a finding, so it drops out of the pass/warn/fail
    tallies on the PDF cover and the executive summary rather than padding
    one of them.
    """
    target = raw.get("lookup_target") or raw.get("domain") or ""
    where = f" at <strong>{_e(target)}</strong>" if target else ""
    return {
        "name": name,
        "status": "unavailable",
        "pill_label": pill_label,
        "verdict": "Not checked by this audit",
        "record": None,
        "configured": False,
        "explanation": (
            f"The DNS query for this domain's {subject}{where} did not complete. "
            "This audit did not get a usable DNS answer. That can be the "
            "domain's nameservers or the audit's own resolver, and the audit "
            "cannot tell which from here. This is not a "
            "finding about the domain, and it does not mean the record is "
            "missing. Nothing about the domain was assessed here."
        ),
        "details": [
            {"type": "info", "text": f"The {name} lookup did not complete, so it was not assessed"},
        ],
        "fix": None,
        "fix_records": None,
        # Two different things produce status "unavailable" and they need
        # different prose above the card: a lookup that never completed, and a
        # lookup that completed but cannot settle the question (DKIM selector
        # probing). Readers branch on this rather than on the pill text.
        #
        # Deliberately not "unavailable_reason": raw results already use that
        # key with an unrelated vocabulary ("dns_lookup_failed", "timeout",
        # "response_too_large"), and one name over two vocabularies means a
        # reader holding either dict cannot tell which it has.
        "unavailable_kind": "lookup_failed",
    }


_DETAIL_TAG_RE = re.compile(r"\b(pct|np|sp|p|rua|ruf|adkim|aspf|fo|rf|ri|t|psd)(?:=|\s+tag\b)")


def _dedupe_details(details: List[Dict]) -> List[Dict]:
    """Drop a detail row that repeats an earlier one: same DMARC tag, same severity.

    The tag breakdown and the engine's issue list both describe p=none and
    pct, so the card said each of them twice. Rows that name no tag are kept.
    A row can name its tag outright with a "tag" key: the p=none pct row
    mentions p=none before pct, and matching on the first tag in its text
    dropped it as a repeat of the p=none row.
    """
    seen = set()
    kept = []
    for d in details:
        m = _DETAIL_TAG_RE.search(d.get("text") or "")
        tag = d.get("tag") or (m.group(1) if m else None)
        key = (tag, d.get("type")) if tag else None
        if key in seen:
            continue
        if key:
            seen.add(key)
        kept.append(d)
    return kept


_GOOGLE_YAHOO_RE = re.compile(
    r"\s*Google, Yahoo, and Microsoft \(Outlook\.com\) require a DMARC record from senders of 5,000 or more messages "
    r"a day to their users(?:, and say|\. They say) non-compliant mail may be rate "
    r"limited, blocked, or sent to spam\.")


def _without_google_yahoo(detail: Dict) -> Dict:
    """A detail with the Google and Yahoo requirement sentence taken out."""
    out = dict(detail)
    for key in ("text", "business_risk"):
        if isinstance(out.get(key), str):
            out[key] = _GOOGLE_YAHOO_RE.sub("", out[key]).strip()
    if not out.get("business_risk"):
        out.pop("business_risk", None)
    return out


def _issue_to_detail(issue: Dict) -> Dict[str, str]:
    """Convert a module issue dict to a frontend detail item."""
    severity = issue.get("severity", "info").lower()
    type_map = {
        "error": "error",
        "critical": "error",
        "warning": "warning",
        "warn": "warning",
        "info": "info",
        "good": "good",
        "ok": "good",
    }
    detail = {
        "type": type_map.get(severity, "info"),
        "text": issue.get("plain_english") or issue.get("issue", ""),
    }
    risk = issue.get("business_risk")
    if risk:
        detail["business_risk"] = risk
    return detail


def _first_fix(issues: List[Dict]) -> Optional[str]:
    """Extract the first actionable fix from issues list."""
    for issue in issues:
        fix = issue.get("fix")
        if fix:
            return fix
    return None


# ============================================================
# Executive Summary (Prompt 16)
# ============================================================

def _join_names(names: List[str]) -> str:
    """Join names for prose: "SPF", "DMARC and SPF", "DMARC, SPF and DKIM"."""
    if not names:
        return ""
    if len(names) == 1:
        return names[0]
    return ", ".join(names[:-1]) + " and " + names[-1]


def _spoofing_detail(vectors: List[Dict]) -> str:
    """Say which spoofing vectors are not protected, in severity order."""
    if not vectors:
        return "No DMARC policy to assess"
    exposed = [v["name"] for v in vectors if v.get("status") == "exposed"]
    partial = [v["name"] for v in vectors if v.get("status") == "partial"]
    # "All" rather than listing every one: at p=none all three are exposed and
    # naming them fills the tile with a list the panel below already shows.
    if len(exposed) == len(vectors):
        return "Every spoofing vector exposed"
    if exposed:
        return f"{_join_names(exposed)} exposed"
    if len(partial) == len(vectors):
        return "Every spoofing vector only partly protected"
    if partial:
        return f"{_join_names(partial)} only partly protected"
    return "Every spoofing vector protected"


# Doc 92: the attack surface vectors as a reader would name them, for the
# verdict sentence. The panel keeps its own names.
_ROUTE_NAMES = {
    "Direct Domain Spoofing": "your exact domain",
    "Subdomain Spoofing": "your subdomains",
    "Non-Existent Subdomain Spoofing": "made-up subdomains",
}


def _route_name(vector_name: str) -> str:
    return _ROUTE_NAMES.get(vector_name, vector_name.lower())


def _psd_on_ordinary_domain(raw: Dict) -> bool:
    """psd=y on a name that is not a public suffix. Its subdomains stop
    aligning with it and with each other, which a Pass card beside its own
    "critical" warning did not say (#360)."""
    if (raw.get("psd") or "").lower() != "y":
        return False
    ext = _tld_extract((raw.get("domain") or "").rstrip(".").lower())
    return bool(ext.domain and (ext.suffix or ext.subdomain))


def _registry_suffix(domain: str, source: Optional[str]) -> Optional[str]:
    """The public suffix a DMARC policy was inherited from, or None.

    news24.co.za has no record and _dmarc.co.za publishes one. co.za has no
    registrable part, so it is a registry's name, not an organizational
    domain the owner controls, and RFC 7489 receivers never query it.
    """
    name = (source or "").rstrip(".").lower()
    if not name:
        return None
    ext = _tld_extract(name)
    if ext.suffix and not ext.domain:
        return name
    own = _tld_extract((domain or "").rstrip(".").lower())
    if own.suffix and name == own.suffix.lower():
        return name
    return None


def _registrable_domain(domain: str) -> str:
    """The audited name's registrable domain, or the name itself."""
    name = (domain or "").rstrip(".").lower()
    return _psl_org_domain(name) or name


def _registry_policy_note(suffix: str, policy: Optional[str]) -> str:
    _pol = f" (p={policy})" if policy else ""
    return (f"A policy{_pol} is published at {suffix}, a public suffix, so it belongs "
            f"to the {suffix} registry and not to this domain. Only receivers on "
            f"RFC 9989 apply it. Receivers on RFC 7489 find no DMARC policy here.")


# Google, Yahoo and Microsoft (Outlook.com) sender requirements, as a
# checklist (2026-10-25). Three rows are DNS records this audit reads and
# grades from their cards. The rest depend on how mail is sent, which no DNS
# lookup can show, and say so rather than guess. "bulk" rows apply to senders
# of about 5,000 or more messages a day to that provider's users.
REQUIREMENT_ROWS_OUTSIDE_DNS = [
    ("alignment", "bulk", "The From domain matches the SPF or DKIM domain (alignment)",
     "Depends on the From address and signing domain each service uses. "
     "Who sends as you shows which services are set up for it."),
    ("reverse_dns", "all", "Sending servers have matching forward and reverse DNS",
     "Your email provider sets this for its own servers. It matters when you "
     "run your own mail server."),
    ("tls", "all", "Mail is sent over an encrypted (TLS) connection",
     "Set by the sending server. Every major email provider does this already."),
    ("unsubscribe", "bulk", "Marketing mail has one-click unsubscribe",
     "A header your email platform adds to each message (RFC 8058)."),
    ("spam_rate", "all", "Spam complaint rate stays below 0.3%",
     "Measured by each mailbox provider. Google shows yours in Postmaster Tools."),
]


_LOOKUP_DID_NOT_COMPLETE = "The lookup did not complete. Run the audit again."


def build_sender_requirements(checks: List[Dict]) -> Optional[Dict]:
    """The provider requirements checklist, or None when this run did not
    read SPF, DKIM and DMARC."""
    cm = {c.get("name", ""): c for c in checks}
    if not all(n in cm for n in ("SPF", "DKIM", "DMARC")):
        return None

    def _graded(card, missing_word, absent_word=None):
        st = card.get("status")
        if st == "unavailable" and card.get("unavailable_kind") != "not_enumerable":
            return "unknown", _LOOKUP_DID_NOT_COMPLETE
        if st == "fail":
            return "not_met", missing_word
        if card.get("configured") and st in ("pass", "warn"):
            return "met", None
        # The lookup completed and found no record. A domain with no MX and
        # no SPF grades amber ("No SPF record (no mail)"), not red, and its
        # row read "Not confirmed", the wording for a lookup that did not
        # complete. The audit did confirm it: the record is absent.
        if absent_word and st != "unavailable" and not (card.get("record") or "").strip():
            return "not_met", absent_word
        return "unknown", None

    spf_st, spf_note = _graded(cm["SPF"], "Missing or broken. See the SPF card.",
                               "No record found. See the SPF card.")
    dkim = cm["DKIM"]
    # A DKIM lookup that did not complete goes to _graded, which says so; only
    # a key not found under the common names gets the enter-your-selector note.
    if dkim.get("no_live_key"):
        # The selector the user named is revoked. The card is amber and
        # "configured" (a record is published), which _graded reads as met.
        dkim_st, dkim_note = ("unknown", "The selector you named is retired. Enter the "
                              "selector your mail is signed with to check it.")
    elif dkim.get("discovery"):
        # The search did not run to the end (out of time, lookups unanswered
        # or failed, or a wildcard), so "no key found under common names"
        # would report a search that did not happen.
        dkim_st, dkim_note = ("unknown", "The selector search could not be completed. "
                              "Enter your selector to check it.")
    elif dkim.get("unavailable_kind") == "not_enumerable" or (
            not dkim.get("configured")
            and dkim.get("status") not in ("fail", "unavailable")):
        dkim_st, dkim_note = ("unknown", "No key found under common names. Enter your "
                              "selector to check it.")
    else:
        dkim_st, dkim_note = _graded(dkim, "No usable key. See the DKIM card.")
    dmarc_st, dmarc_note = _graded(cm["DMARC"], "Missing or broken. See the DMARC card.")
    if dmarc_st == "met":
        _pol = cm["DMARC"].get("effective_policy")
        dmarc_note = (f"p={_pol} meets it." if _pol else None)

    rows = [
        {"key": "spf", "applies": "all", "label": "SPF record published",
         "status": spf_st, "note": spf_note},
        {"key": "dkim", "applies": "all", "label": "DKIM key published",
         "status": dkim_st, "note": dkim_note},
        {"key": "dmarc", "applies": "bulk", "label": "DMARC record published, p=none or stronger",
         "status": dmarc_st, "note": dmarc_note},
    ] + [
        {"key": k, "applies": a, "label": label, "status": "outside_dns", "note": note}
        for k, a, label, note in REQUIREMENT_ROWS_OUTSIDE_DNS
    ]
    dns_rows = [r for r in rows if r["status"] != "outside_dns"]
    met = sum(r["status"] == "met" for r in dns_rows)
    not_met = sum(r["status"] == "not_met" for r in dns_rows)
    if not_met:
        summary = (f"Your DNS misses {not_met} of the {len(dns_rows)} requirements it can show. "
                   "Mailbox providers may reject or filter your mail until "
                   + ("it is" if not_met == 1 else "they are") + " fixed.")
        state = "fail"
    elif met == len(dns_rows):
        summary = (f"Your DNS meets all {len(dns_rows)} requirements it can show. "
                   f"The other {len(rows) - len(dns_rows)} depend on how you send.")
        state = "pass"
    elif met == 0:
        # Nothing met and nothing missed: every lookup failed, so "meets 0 of
        # 3 ... the rest could not be confirmed" contradicted itself.
        failed = any(r["note"] == _LOOKUP_DID_NOT_COMPLETE for r in dns_rows)
        summary = (f"None of the {len(dns_rows)} requirements could be confirmed"
                   + (": the lookups did not complete." if failed else "."))
        state = "neutral"
    else:
        summary = (f"Your DNS meets {met} of the {len(dns_rows)} requirements it can show; "
                   "the rest could not be confirmed.")
        state = "neutral"
    return {"state": state, "summary": summary, "met": met, "not_met": not_met,
            "dns_total": len(dns_rows), "rows": rows}


def build_executive_summary(checks: List[Dict], roadmap: Dict,
                            is_no_mail: bool = False, scope: Optional[str] = None) -> Dict:
    """Build the executive summary card shown at the very top of results.

    Returns a dict with: verdict, spoofing_protection, dmarcbis_readiness,
    protocol_coverage, biggest_risk, and has_record_builder.
    """
    check_map = {c.get("name", ""): c for c in checks}
    dmarc = check_map.get("DMARC", {})

    # A check whose DNS query never completed carries status "unavailable"
    # and an empty record. Every gate below tests for "fail", so without
    # this guard an unavailable check reads as "nothing wrong here" and the
    # summary issues an explicit all clear about records it never read.
    #
    # DKIM has a second way to arrive at "unavailable": the probe completed and
    # still could not settle the question, because selectors are not
    # enumerable from DNS. That is not a lookup that failed, and every sentence
    # below keyed off `unread` says the lookups did not complete, so it is kept
    # out of that list and carried separately.
    def _unavailable(name):
        card = check_map.get(name, {})
        return (card.get("status") == "unavailable"
                and card.get("unavailable_kind") != "not_enumerable")

    def _scoped_out(name):
        """This run's scope never queried this check at all.

        scope=dns_security never runs DMARC/SPF/DKIM, so
        those checks are absent from check_map entirely rather than marked
        "unavailable". Falling through to the else branch below asserted
        "Your domain has email authentication configured" from checks that
        never queried DNS.
        """
        return name not in check_map

    def _unconfirmed(name):
        return check_map.get(name, {}).get("unavailable_kind") == "not_enumerable"

    dmarc_unavailable = _unavailable("DMARC")
    spf_unavailable = _unavailable("SPF")
    dkim_unavailable = _unavailable("DKIM")
    dkim_unconfirmed = _unconfirmed("DKIM")
    unread = [n for n, u in (("DMARC", dmarc_unavailable),
                             ("SPF", spf_unavailable),
                             ("DKIM", dkim_unavailable)) if u]
    auth_unavailable = bool(unread)
    unread_names = _join_names(unread)
    unread_verb = "lookups did" if len(unread) > 1 else "lookup did"

    # Unavailable (a lookup ran and failed) and scoped out (this run never
    # queried it) are different facts, but the same one for a verdict: the
    # audit did not read the record and cannot make a claim about it. Used
    # for the verdict and the two metrics computed from the DMARC record.
    # Kept separate from unread/auth_unavailable above, which the
    # deliverability summary and the biggest-risk section below use with
    # their original, narrower meaning: deliverability already names a
    # scoped-out check with its own "outside the scope of this run"
    # sentence, and conflating the two here made this block's generic
    # "lookup did not complete" caveat overwrite that sentence.
    dmarc_unassessed = dmarc_unavailable or _scoped_out("DMARC")
    spf_unassessed = spf_unavailable or _scoped_out("SPF")
    dkim_unassessed = dkim_unavailable or _scoped_out("DKIM")
    unassessed = [n for n, u in (("DMARC", dmarc_unassessed),
                                 ("SPF", spf_unassessed),
                                 ("DKIM", dkim_unassessed)) if u]
    auth_unassessed = bool(unassessed)

    # ── Part 1: One-sentence verdict ─────────────────────────
    attack_surface = dmarc.get("attack_surface")
    health = (dmarc.get("tag_breakdown") or {}).get("health", {})
    health_status = health.get("status", "")
    dmarc_status = dmarc.get("status", "")
    spf_check = check_map.get("SPF", {})
    spf_status = spf_check.get("status", "")
    # The policy that applies to this name. For an inherited subdomain the
    # health verdict above describes the parent's record, whose p= may not be
    # the policy this name gets (github.com p=quarantine, sp=reject).
    _eff_policy = dmarc.get("effective_policy")
    _inherited_from = dmarc.get("inherited_from")

    # Count protected vectors.
    #
    # "Reporting Intelligence" is one of the four vectors and it is not a
    # spoofing vector: it describes whether you can see what your policy is
    # doing, not whether an attacker can send as you. Counting it in a metric
    # labelled Spoofing Protection meant a missing rua cost a domain a
    # spoofing point, so a domain rejecting every failing message scored 2 of 4
    # and one quarantining every failing message scored 0 of 4. rua is OPTIONAL
    # in RFC 7489 section 6.3 and in RFC 9989. It stays in the panel, where it
    # belongs; it is out of this count.
    _all_vectors = (attack_surface or {}).get("vectors", [])
    vectors = [v for v in _all_vectors if v.get("name") != "Reporting Intelligence"]
    _vector_total = len(vectors)
    protected_count = sum(1 for v in vectors if v.get("status") == "protected")
    exposed_count = sum(1 for v in vectors if v.get("status") == "exposed")
    partial_count = sum(1 for v in vectors if v.get("status") == "partial")
    # The vector the headline is about: mail that fakes the domain itself.
    _direct_protected = not any(v.get("name") == "Direct Domain Spoofing"
                                and v.get("status") != "protected" for v in vectors)

    # A red DMARC, SPF or DKIM card is a broken record. The vector count reads
    # only the DMARC policy, so gitlab.com (p=reject, SPF at 13 lookups and a
    # PermError) read "blocks spoofed email across all vectors, with minor
    # improvements available" beside a red SPF card.
    _broken_auth = [n for n in ("DMARC", "SPF", "DKIM")
                    if check_map.get(n, {}).get("status") == "fail"]
    # A domain that sends and receives no mail has nothing to protect beyond
    # refusing mail in its name. That needs both directions closed: a null MX
    # (no inbound) and a null SPF record (no outbound), plus p=reject. One of
    # them alone can sit beside working mail in the other direction.
    _statuses = [c.get("status") for c in checks]
    _null_mx = check_map.get("MX Records", {}).get("pill_label") == PILL_NULL_MX
    _null_spf = (check_map.get("SPF", {}).get("record") or "").strip().lower() == "v=spf1 -all"
    _defensive_clean = (is_no_mail and _null_mx and _null_spf
                        and _eff_policy == "reject" and "fail" not in _statuses)
    # pct=0 on p=quarantine: RFC 7489 receivers act on none of the failing
    # mail, so the policy counts as not enforcing.
    _rec_tags = _parse_record_tags(dmarc.get("record") or "")
    _quarantine_pct0 = (_eff_policy == "quarantine"
                        and (_rec_tags.get("pct") or "").strip() == "0"
                        and dmarc_status != "fail")
    # t=y (RFC 9989 section 4.7): receivers on RFC 9989 apply one level
    # below p, so p=reject is applied as quarantine and p=quarantine as none.
    # The card warns; the summary read the published p= alone and said
    # "protected" and "Full" beside it.
    _testing_flag = ((_rec_tags.get("t") or "").strip().lower() == "y"
                     and _eff_policy in ("reject", "quarantine")
                     and dmarc_status != "fail")
    if _testing_flag and _eff_policy == "reject":
        _testing_sentence = ("While t=y is set, receivers on RFC 9989 send forged mail to "
                             "spam instead of refusing it.")
    else:
        _testing_sentence = ("While t=y is set, receivers on RFC 9989 take no action on "
                             "forged mail. Older receivers still send it to spam.")
    # An SPF term that authorizes every server (+all, or one reached through
    # an include) lets forged mail pass SPF aligned, and so pass DMARC,
    # whatever the policy asks.
    _spf_open = spf_check.get("verdict") == "Authorizes the entire internet to send as you"
    # Set when a branch below names a broken record or a domain with no mail,
    # so the no-reporting sentence further down does not replace it.
    _verdict_final = False

    # Ahead of every other branch: if a lookup never completed, this report
    # cannot say the domain is healthy or that a record is absent. Saying
    # either would be a claim the audit did not establish.
    if auth_unassessed:
        # Two different facts share this branch and must not share a
        # sentence. A lookup that failed is a DNS event; a check that was
        # out of scope never queried DNS at all, and telling the reader DNS
        # "did not answer" about it is false.
        _scoped = [n for n in ("DMARC", "SPF", "DKIM") if _scoped_out(n)]
        _failed_sentence = (
            "Parts of this domain's DNS did not answer, so its email authentication "
            f"was not assessed. The {unread_names} {unread_verb} not complete, and this "
            "report cannot say whether those records exist."
        )
        # Only some of the three lookups failed. "Email authentication was
        # not assessed" then contradicts the cards that were read (a DMARC
        # card passing at p=reject beside it), so the sentence names the
        # unread record and says what the others showed.
        _read = [n for n in ("DMARC", "SPF", "DKIM")
                 if n in check_map and n not in unread]
        if unread and _read:
            _in_place = [n for n in _read
                         if check_map[n].get("status") in ("pass", "warn")
                         and check_map[n].get("configured")]
            _broken = [n for n in _read if check_map[n].get("status") == "fail"]
            _failed_sentence = (
                f"The {unread_names} {unread_verb} not complete, so this report cannot "
                f"say whether {'those records exist' if len(unread) > 1 else 'that record exists'}."
            )
            if _in_place:
                _failed_sentence += (f" {_join_names(_in_place)} "
                                     f"{'were read and are' if len(_in_place) > 1 else 'was read and is'}"
                                     " in place.")
            if _broken:
                _failed_sentence += (f" {_join_names(_broken)} "
                                     f"{'were read and need' if len(_broken) > 1 else 'was read and needs'}"
                                     " fixing.")
            _failed_sentence += " Run the audit again to read the rest."
        if len(_scoped) == 3:
            _scoped_sentence = (
                "This run did not check email authentication. DMARC, SPF, and DKIM "
                "were outside its scope, so this report makes no claim about them. "
                "Run Full audit or Spoofing protection for that."
            )
        else:
            _scoped_sentence = (
                f"This run did not check {_join_names(_scoped)}, which "
                f"{'were' if len(_scoped) > 1 else 'was'} outside its scope, so this "
                "report makes no claim about "
                f"{'them' if len(_scoped) > 1 else 'it'}. Run the Complete Audit or "
                "Email Security scope for that."
            )
        if unread and _scoped:
            verdict = f"{_failed_sentence} {_scoped_sentence}"
        elif _scoped:
            verdict = _scoped_sentence
        else:
            verdict = _failed_sentence
    elif _defensive_clean:
        # example.com: null MX, v=spf1 -all, p=reject. "Blocks spoofed email
        # across all vectors, with minor improvements available" described a
        # sending domain with work left to do.
        verdict = ("This domain is set up to send and receive no email, and asks "
                   "receivers to refuse any mail that uses its name.")
        if "warn" not in _statuses:
            verdict += " Nothing to fix."
        _verdict_final = True
    elif dmarc_status == "fail" and dmarc.get("pill_label") == "Missing":
        if spf_check.get("pill_label") == "Missing":
            verdict = (
                "Your domain is missing the two records that let receivers tell your "
                "real mail from forgeries (SPF and DMARC)."
            )
        else:
            verdict = ("Your domain has no DMARC record, so receiving mail servers get "
                       "no instruction for mail that fails authentication.")
        # The policy above it is a registry's, not this domain's, and the
        # verdict does not credit the domain with it.
        _reg_sfx = (dmarc.get("registry_policy") or {}).get("suffix")
        if _reg_sfx:
            verdict += (f" The policy found at {_reg_sfx} belongs to the {_reg_sfx} registry, "
                        "and only receivers on RFC 9989 apply it.")
    elif dmarc_status == "fail" and dmarc.get("multiple_records"):
        # Receivers discard every record when there is more than one, so
        # neither record's p= is the policy and none of the branches below,
        # which read the policy, may describe it.
        verdict = (
            f"Your domain publishes {len(dmarc['multiple_records'])} DMARC records, so "
            "receivers ignore them all and apply no DMARC policy."
        )
    elif ((health_status == "monitoring" and _eff_policy in (None, "none"))
          or (health_status == "attention" and _eff_policy == "none")):
        # p=none with or without rua. Without rua the health verdict is
        # "attention", and the sentence is the same: nothing is requested.
        verdict = ("Your DMARC policy is p=none, which asks receiving mail servers to "
                   "take no action on mail that fails authentication. Each server "
                   "decides on its own.")
    elif _broken_auth and exposed_count == 0:
        # Every branch below this one reads the DMARC policy alone and can
        # call the domain fully or strongly protected, which a broken record
        # contradicts. An exposed vector already gets an honest sentence there.
        _n_broken = len(_broken_auth)
        _records = ("one record is broken" if _n_broken == 1
                    else f"{('two', 'three')[_n_broken - 2]} records are broken")
        _names = _join_names(_broken_auth)
        if dmarc_status == "fail":
            verdict = (f"Receivers may not apply this domain's DMARC policy, because "
                       f"{_records}: {_names}.")
        elif _eff_policy == "reject":
            verdict = f"Receivers are asked to refuse forged mail, but {_records}: {_names}."
        else:
            verdict = f"Receivers are asked to send forged mail to spam, but {_records}: {_names}."
        _verdict_final = True
    elif _quarantine_pct0:
        # p=quarantine with pct=0: RFC 7489 receivers apply the policy to
        # none of the failing mail (section 6.6.4), and RFC 9989 receivers
        # ignore pct. The subdomain routes read "partial" from sp alone, so
        # no branch below may say anything is blocked.
        verdict = ("Your policy is set to cover none of the forged mail (pct=0), so "
                   "receivers that still read pct do not block any of it.")
        _verdict_final = True
    elif _testing_flag:
        verdict = _testing_sentence
        _verdict_final = True
    elif _vector_total and protected_count == _vector_total:
        # An inherited name's readiness is the parent record's, and the
        # improvements it names are made at the parent, not here.
        if health_status == "ready" or _inherited_from:
            verdict = ("Receiving mail servers are asked to refuse mail that fails "
                       "authentication for this domain and its subdomains.")
        else:
            verdict = ("Receiving mail servers are asked to refuse mail that fails "
                       "authentication for this domain. Smaller improvements are under "
                       "What to do.")
    elif protected_count >= 3 and exposed_count == 0:
        verdict = ("Receivers are asked to block most forged mail from this domain. "
                   "One route is only partly covered.")
    elif exposed_count >= 2:
        _open = _join_names([_route_name(v["name"]) for v in vectors
                             if v.get("status") == "exposed"])
        verdict = (f"Your settings do not ask receivers to block forged mail sent as "
                   f"{_open}. Each receiver decides on its own.")
    elif exposed_count == 1:
        weakest = [v for v in vectors if v.get("status") == "exposed"]
        _route = _route_name(weakest[0]["name"]) if weakest else "one route"
        # "Block most" holds only when every other route is protected. A
        # partial route is not blocked, so naming it is the honest sentence.
        _weaker = [_route_name(v["name"]) for v in vectors if v.get("status") == "partial"]
        if _weaker:
            verdict = (f"Your settings do not ask receivers to block forged mail sent as "
                       f"{_route}, and the request is weaker for {_join_names(_weaker)}.")
        else:
            verdict = f"Your settings block most forged mail, but not {_route}."
    elif partial_count > 0:
        if _eff_policy == "quarantine":
            verdict = ("Receivers are asked to send forged mail to spam rather than "
                       "refuse it (p=quarantine).")
        else:
            _weak = _join_names([_route_name(v["name"]) for v in vectors
                                 if v.get("status") == "partial"])
            verdict = (f"Receivers are asked to block forged mail, but the request is "
                       f"weaker for {_weak}.")
    else:
        verdict = "Your domain has email authentication configured."

    # Check if enforcement exists but no reporting. Skipped when something
    # went unread, so this cannot overwrite the verdict set above.
    # Only an enforcing policy blocks anything: a p=none record without rua
    # grades "attention" and must not read "blocks spoofed email".
    if (not auth_unassessed and not _verdict_final
            and _eff_policy != "none"
            and health_status in ("ready", "compatible", "attention")):
        tb = dmarc.get("tag_breakdown") or {}
        cw = tb.get("config_warnings", [])
        has_no_rua = any(w.get("title") == "No aggregate reporting" for w in cw)
        if has_no_rua:
            verdict = ("Receivers are asked to block forged mail, but you get no reports on "
                       "what they block or whether your own mail passes.")

    # ── Part 1b: The headline ────────────────────────────────
    # The verdict above describes a policy; the headline answers whether the
    # domain is protected. It walks the same branches in the same order and
    # says the state in the visitor's terms. A branch the headline table has
    # no row for keeps its verdict sentence, so nothing it named is lost.
    # state picks the colour, icon picks the glyph; the page and the PDF
    # cover both print the headline.
    def _headline():
        if dmarc_unavailable:
            return ("We couldn't check your spoofing protection. Run the audit again.",
                    "neutral", "refresh")
        if _scoped_out("DMARC"):
            return None, "neutral", None
        if auth_unassessed:
            # DMARC was read, SPF or DKIM was not. The verdict says which.
            return verdict, "neutral", "refresh"
        if _defensive_clean:
            return verdict, "pass", "shield-check"
        if dmarc_status == "fail" and dmarc.get("pill_label") == "Missing":
            line = "Your domain publishes no protection against spoofing."
            _sfx = (dmarc.get("registry_policy") or {}).get("suffix")
            if _sfx:
                line += (f" The policy found at {_sfx} belongs to the {_sfx} registry, "
                         "and only receivers on RFC 9989 apply it.")
            return line, "fail", "shield-x"
        if dmarc_status == "fail" and dmarc.get("inherits_past_duplicates"):
            return (f"Receivers ignore the DMARC records at this name and apply the policy "
                    f"inherited from {dmarc.get('inherited_from')}.", "fail", "shield-x")
        if dmarc_status == "fail":
            # Multiple records, a malformed version tag (lowercase v=dmarc1)
            # or a record no parser can read: receivers discard it.
            return ("Your spoofing protection record has an error, so receivers ignore it.",
                    "fail", "shield-x")
        if _broken_auth and exposed_count == 0:
            return verdict, "fail", "shield-x"
        if _quarantine_pct0:
            return verdict, "warn", "warning"
        if (dmarc.get("aggregate_reports_dropped") and dmarc_status == "warn"
                and (_eff_policy != "none" or scope in INBOX_SCOPES)):
            # espn.com sends reports to disney.com, which has not authorized
            # them. The policy is in force; the reports are thrown away.
            return ("Your DMARC record is in force, but the reports it asks for "
                    "are dropped.", "warn", "warning")
        if _eff_policy == "none":
            # Doc 104: Email Deliverability asks whether the domain meets the
            # providers' DMARC requirement, and p=none does. The card says
            # when it graded the record that way; without rua it did not.
            if (scope in INBOX_SCOPES and dmarc.get("graded_for_scope") == scope
                    and dmarc_status == "pass"):
                return ("Your domain publishes the DMARC record mailbox providers ask "
                        "bulk senders for. It does not block forged mail yet.",
                        "pass", "shield-check")
            return ("Your domain does not yet ask receivers to block mail that fakes it.",
                    "warn", "warning")
        if _eff_policy not in ("reject", "quarantine"):
            return verdict, "neutral", None
        _pct = (_rec_tags.get("pct") or "").strip()
        if _pct and not (_pct.isascii() and _pct.isdigit() and int(_pct) >= 100):
            # pct below 100 covers part of the forged mail; no row says that.
            return verdict, "warn", "warning"
        if _testing_flag:
            return _testing_sentence, "warn", "warning"
        if _inherited_from:
            _sp = _np = _eff_policy
        else:
            _sp = (_rec_tags.get("sp") or "").strip().lower() or _eff_policy
            _np = (_rec_tags.get("np") or "").strip().lower() or _sp
        if _sp == "none":
            return ("Your domain is protected, but its subdomains are not.",
                    "warn", "shield-half")
        if _sp not in ("reject", "quarantine") or _np not in ("reject", "quarantine"):
            # An unknown sp= value or np=none: subdomains that do not exist
            # are open while real ones are covered. No row says that either.
            return verdict, "warn", "warning"
        if _eff_policy == "reject":
            return "Your domain is protected against spoofing.", "pass", "shield-check"
        return "Mail that fakes your domain goes to spam.", "warn", "shield-check"

    headline, headline_state, headline_icon = _headline()

    # ── Part 2: Three key metrics ────────────────────────────

    # Metric 1: Spoofing Protection
    if dmarc_unassessed:
        spoof_label, spoof_color = "Not assessed", "neutral"
    elif _vector_total and protected_count == _vector_total:
        spoof_label, spoof_color = "Full", "green"
    elif (protected_count == _vector_total - 1 and _vector_total > 1
          and _direct_protected):
        spoof_label, spoof_color = "Strong", "green"
    elif protected_count >= 1 and not _direct_protected:
        # p=none (or anything short of protecting the domain itself) leaves
        # direct spoofing open, whatever sp and np cover.
        spoof_label, spoof_color = "Partial", "amber"
    elif protected_count >= 1 and partial_count:
        spoof_label, spoof_color = "Partial", "amber"
    elif protected_count >= 1:
        spoof_label, spoof_color = "Weak", "red"
    elif partial_count:
        spoof_label, spoof_color = "Partial", "amber"
    else:
        spoof_label, spoof_color = "None", "red"

    # No attack surface means no DMARC record, unless the DMARC lookup is the
    # thing that failed, in which case zero vectors is not a finding.
    if not attack_surface and not dmarc_unassessed:
        spoof_label, spoof_color = "None", "red"
        protected_count = 0
        _vector_total = 0

    # Red is for a DMARC record that is missing or unusable, which is the DMARC
    # card failing. p=none is published and weak, amber on the card and in the
    # counters, so the tile cannot be redder than the card beside it.
    if spoof_color == "red" and dmarc_status != "fail":
        if spoof_label == "None":
            spoof_label = "Monitoring only"
        spoof_color = "amber"

    _spoof_detail_override = None
    if (dmarc_status == "fail" and attack_surface and spoof_color != "red"
            and not dmarc.get("inherited_from")):
        # The card fails for a record receivers may discard (a duplicated
        # tag, a character they cannot parse). The vectors are read from the
        # policy text, so the tile said "Full" under a headline that said
        # receivers ignore the record (#350, #362).
        spoof_label, spoof_color = "None", "red"
        _spoof_detail_override = "The DMARC record has an error, so its policy may not apply"
    elif not dmarc_unassessed and attack_surface and _spf_open:
        # The policy is never applied to forged mail that passes SPF. With no
        # DMARC record there is no policy to bypass, so the tile keeps "None".
        spoof_label, spoof_color = "Bypassed", "red"
        _spoof_detail_override = "SPF authorizes every server, so forged mail passes DMARC"
    elif not dmarc_unassessed and _testing_flag and spoof_label in ("Full", "Strong"):
        spoof_label, spoof_color = "Partial", "amber"
        _spoof_detail_override = ("t=y: receivers on RFC 9989 quarantine instead of refusing"
                                  if _eff_policy == "reject"
                                  else "t=y: receivers on RFC 9989 take no action")

    spoofing_protection = {
        "label": spoof_label,
        "color": spoof_color,
        # Names what is not protected instead of counting what is.
        #
        # "2/3 spoofing vectors protected" hides the difference between a
        # vector that is partial and one that is exposed, which are very
        # different domains with the same fraction, and the denominator moves
        # whenever the vector list changes. The composite grade was removed
        # from this tool in April 2026 for the same reason: a number flattens
        # a report whose value is in the specifics. The per-dimension label
        # survived that removal deliberately and is kept; only the arithmetic
        # beside it is replaced with the thing it was standing in for.
        "detail": ("Not in this run's scope." if _scoped_out("DMARC")
                   else "DMARC lookup did not complete" if dmarc_unavailable
                   else _spoof_detail_override or _spoofing_detail(vectors)),
    }
    # The tile reads the DMARC policy. An SPF record that authorizes every
    # server bypasses that policy (the branch above), and an SPF lookup that
    # did not complete leaves that unread, so a green tile says what it rests on.
    if (spf_unavailable and not dmarc_unassessed and spoof_color == "green"):
        spoofing_protection["detail"] = "By the DMARC policy. SPF was not read"

    # Metric 2: RFC 9989 Readiness
    readiness_map = {
        "ready": ("Ready", "green"),
        "compatible": ("Compatible", "blue"),
        "monitoring": ("In progress", "amber"),
        "attention": ("In progress", "amber"),
        "misconfigured": ("Edits suggested", "red"),
    }
    if dmarc_unassessed:
        # "Edits suggested" would be advice drawn from a record never read.
        rd_label, rd_color = "Not assessed", "neutral"
    elif health_status and health_status in readiness_map:
        rd_label, rd_color = readiness_map[health_status]
    else:
        # Doc 92: "Edits suggested" replaced "Action needed". With no record
        # at all there is nothing to edit, so that case says so.
        rd_label = "No record" if dmarc.get("pill_label") == "Missing" else "Edits suggested"
        rd_color = "red"

    # Same rule as the spoofing tile: red belongs to a DMARC card that fails.
    # A published record the card grades amber cannot read "Edits suggested" in
    # red beside it.
    if rd_color == "red" and dmarc_status != "fail":
        rd_label, rd_color = "In progress", "amber"

    dmarcbis_readiness = {
        "label": rd_label,
        "color": rd_color,
    }

    # Metric 3: Protocol Coverage
    protocol_names = ["DMARC", "SPF", "DKIM", "MTA-STS", "TLS-RPT", "DANE", "DNSSEC", "BIMI", "CAA"]
    configured = 0
    assessed = 0
    for pname in protocol_names:
        # A protocol this run never checked is not evidence either way. A scoped
        # audit produces no card at all, and check_map.get returned an empty
        # dict whose "" status and "" pill scored as assessed-and-not-configured,
        # so a dmarc-scope run with one perfect record reported "1/9" and the
        # About page then said the cover scored nine of a list holding one name.
        if pname not in check_map:
            continue
        c = check_map[pname]
        st = c.get("status", "")
        # A lookup that never completed is not evidence either way either, so it
        # leaves the denominator instead of scoring as "not configured".
        # Otherwise a protocol nobody could read is indistinguishable from
        # one the domain genuinely does not publish.
        if st == "unavailable":
            continue
        # A check that does not apply (a null MX or null SPF domain, where
        # DKIM, MTA-STS, TLS-RPT, BIMI and DANE are waived) is not a gap the
        # domain could close. example.com read 3/9 with five of the nine
        # cards saying "Does not apply"; it publishes everything it can,
        # which is 3/4.
        if c.get("pill_label") == PILL_NOT_APPLICABLE:
            continue
        assessed += 1
        # "configured" is set by the transform layer from the check result
        # itself (a record was found), not guessed here from pill_label text.
        # Testing pill_label against a hardcoded allowlist missed every label
        # meaning "nothing published" that wasn't in the allowlist ("Not
        # found", "Not enabled", "No mail", "None", "N/A"), and separately let
        # a pass-status card with no record (BIMI, DANE "N/A"/"Not configured")
        # count as configured without looking at the pill at all.
        if c.get("configured"):
            configured += 1

    total_protocols = assessed
    # Doc 40: the web ring and the PDF cover no longer read this colour
    # (coverage is a count, not a defect). Kept in the JSON for one release.
    # Thresholds stay proportional so they mean the same thing when the
    # denominator shrinks. At the full nine these are the original 7 and 4.
    ratio = (configured / total_protocols) if total_protocols else 0.0
    if not total_protocols:
        cov_color = "neutral"
    elif ratio >= 7 / 9:
        cov_color = "green"
    elif ratio >= 4 / 9:
        cov_color = "amber"
    else:
        cov_color = "red"

    protocol_coverage = {
        "configured": configured,
        "total": total_protocols,
        "color": cov_color,
    }

    # ── Part 3: Biggest risk ─────────────────────────────────
    roadmap_items = roadmap.get("items", [])
    # A red Nameservers card during an unread audit is the same outage the
    # unread message below already names ("once the nameservers are
    # answering"), so its row does not displace that message.
    _urgent = any(i.get("priority") in ("critical", "high")
                  and not (auth_unavailable and i.get("protocol") == "Nameservers")
                  for i in roadmap_items)
    if auth_unavailable and not _urgent:
        # The roadmap gates on "fail", so an unread record contributes no item
        # and some minor nicety floats to the top. Presenting that as the
        # biggest risk implies the real ones were weighed, and they were not.
        biggest_risk_detail = ""
        biggest_risk = (
            "This audit could not read part of this domain's DNS, so it cannot name the "
            f"biggest risk. The {unread_names} {unread_verb} not complete. Re-run the audit "
            "in a few minutes."
        )
    else:
        # A low-priority item (an optional nicety like an explicit np= tag)
        # floating to the top of an otherwise-empty roadmap is the same
        # failure mode as the auth_unavailable case above: presenting it as
        # "the biggest risk" implies real risks were weighed and lost, when
        # none were found at all.
        # An optional protocol that is not set up is never a warning
        # (CLAUDE.md), so it is not the biggest risk either; do_first below
        # leaves it out on the same rule. It made "Configure MTA-STS" the
        # biggest risk of a clean domain, ticked green on PDF page 1.
        risk_candidates = [i for i in roadmap_items if i.get("priority") != "low"
                           and not i.get("self_clearing")
                           and not i.get("optional")]
        if risk_candidates:
            top = risk_candidates[0]
            # The action is the headline and the impact is the line under it.
            # Showing the impact alone printed a card verdict ("SPF record
            # configured") as the biggest risk, and sentences that start
            # "These keys" with nothing for "these" to point at.
            biggest_risk = top.get("action") or top.get("impact", "")
            biggest_risk_detail = top.get("impact", "") if top.get("action") else ""
        elif roadmap_items:
            biggest_risk = "No urgent problems. Smaller improvements are under What to do."
            biggest_risk_detail = ""
        else:
            # An empty roadmap hides the Priorities list, so the sentence above
            # would point at nothing. Every fail or warn card has a roadmap row,
            # so an empty one means nothing that was assessed needs fixing.
            biggest_risk = "Nothing to fix. Every check the audit could assess passed."
            biggest_risk_detail = ""

    # Doc 92: "Do these first", the top of the plan in plain words. Taken in
    # plan order from rows that are neither optional extras nor low priority,
    # so it is empty when nothing is urgent.
    do_first = [
        {"plain_head": i.get("plain_head", ""), "title": i.get("action", ""),
         "priority": i.get("priority"), "protocol": i.get("protocol")}
        for i in roadmap_items
        if not i.get("optional") and i.get("priority") != "low"
        and not i.get("self_clearing")
    ][:3]
    # The audit could not read part of the DNS, so it cannot rank what is
    # left. The page and the PDF both show the could-not-read message alone.
    if auth_unavailable and not _urgent:
        do_first = []

    # ── Part 4: has_record_builder flag ──────────────────────
    has_record_builder = dmarc.get("record_builder") is not None

    # ── Part 5: Deliverability summary ────────────────────────
    deliverability_issues = []
    if dmarc_status == "fail" and dmarc.get("pill_label") == "Missing":
        deliverability_issues.append("no DMARC record")
    elif dmarc_status == "fail" and dmarc.get("multiple_records"):
        deliverability_issues.append("more than one DMARC record")
    elif health_status == "monitoring" and scope not in INBOX_SCOPES:
        # Under Email Deliverability p=none meets the requirement (Doc 104).
        deliverability_issues.append("DMARC is in monitoring mode (p=none)")

    if spf_status == "fail" and spf_check.get("pill_label") == "Missing":
        deliverability_issues.append("no SPF record")

    # Read the band, not the detail prose. This used to match the substrings
    # "near" or "at" in the card text, which any sentence can contain.
    # "at" matched "satisfy" in the over-limit text, which is the only reason a
    # PermError record ever reached a sentence here, and it was the near one.
    _spf_band = _spf_card_band(spf_check)
    if _spf_band == "over":
        deliverability_issues.append("SPF lookup count is over the limit")
    elif _spf_band == "near":
        deliverability_issues.append("SPF lookup count is at or near the limit")

    # DKIM that could not be confirmed by probing is not an issue to list: the
    # domain may well sign under a selector this audit never guessed. It is
    # also not something to pass over in silence, because the all-clear below
    # would otherwise read as covering it. It gets a caveat, not a finding.

    if is_no_mail:
        # A null MX domain sends no mail, so there is no inbox placement to
        # report on. Everything below is about mail this domain does not
        # send, including the caveats.
        deliverability_summary = (
            "This domain declares that it handles no mail, so there is no "
            "inbox placement to report on. Its authentication records are "
            "configured to say so."
        )
    elif deliverability_issues:
        top_issue = deliverability_issues[0]
        if "no DMARC" in top_issue:
            deliverability_summary = (
                "Without DMARC, receivers have no instruction for mail that fails "
                "authentication, and you get no reports about who is sending as you. "
                "Google, Yahoo, and Microsoft (Outlook.com) require DMARC of bulk senders "
                "(Google and Microsoft set the line at 5,000 messages a day); below that it is optional but "
                "still the only way to see what is being sent in your name."
            )
        elif "more than one DMARC" in top_issue:
            deliverability_summary = (
                "Your domain publishes more than one DMARC record, so receivers apply no "
                "DMARC policy and send you no reports until only one remains."
            )
        elif "p=none" in top_issue:
            deliverability_summary = "Your DMARC policy is monitoring only (p=none). It provides visibility, not protection, until you move to p=quarantine or p=reject."
        elif "no SPF" in top_issue:
            deliverability_summary = "Without SPF, receivers cannot verify your sending servers. This is a common cause of emails going to spam."
        elif "over the limit" in top_issue:
            deliverability_summary = (
                "Your SPF record needs more than 10 DNS lookups, so receivers return PermError. "
                "Some or all of your mail fails SPF, depending on the order of the record. "
                "For that mail, DMARC relies on DKIM alone."
            )
        elif "SPF lookup" in top_issue:
            deliverability_summary = "Your SPF record is near the 10-lookup limit. Adding one more email service could break SPF for all your email."
        else:
            deliverability_summary = f"Your configuration has {len(deliverability_issues)} issue{'s' if len(deliverability_issues) != 1 else ''} that may affect inbox placement."
    else:
        # Only name the protocols this run actually assessed. The all-clear used
        # to state that SPF, DKIM and DMARC were properly set up on a scoped
        # audit that never queried two of them. auth_unavailable below covers the
        # read-and-failed case; this covers the never-ran case.
        _assessed_auth = [n for n in ("SPF", "DKIM", "DMARC")
                          if check_map.get(n, {}).get("status") not in (None, "unavailable")]
        # DKIM that ran and could not be confirmed is not out of scope, and the
        # caveat appended below already says what happened to it. Naming it here
        # as well would tell the reader it was never checked.
        _out_of_scope = [n for n in ("SPF", "DKIM", "DMARC")
                         if n not in _assessed_auth and not _unconfirmed(n)]
        if len(_assessed_auth) == 3:
            # "Properly set up" is a claim about the records, not about whether
            # the lookups ran. A warn card is a record that works and is weak,
            # so the all-clear used to sit above a verdict of "significant gaps"
            # and under a plan telling the reader what to change.
            _auth_all_pass = all(check_map.get(n, {}).get("status") == "pass"
                                 for n in ("SPF", "DKIM", "DMARC"))
            _dkim_card = check_map.get("DKIM", {})
            if _auth_all_pass:
                deliverability_summary = "SPF, DKIM, and DMARC are set up correctly. Placement from here depends on reputation and engagement, which DNS cannot show."
            elif _dkim_card.get("status") == "fail":
                # A failed DKIM card is a key no receiver can use, or no key
                # at the selector named. "All in place" counted it as working.
                deliverability_summary = (
                    "DKIM has a problem that needs fixing, so SPF, DKIM, and DMARC are "
                    "not all in place yet. What to do lists the fix.")
            elif _dkim_card.get("no_live_key"):
                deliverability_summary = (
                    "The DKIM selector you named is retired and signs nothing, so this "
                    "audit did not see a working DKIM key. What to do lists what to check.")
            else:
                deliverability_summary = "SPF, DKIM, and DMARC are all in place. What to do lists what to tighten."
        elif _assessed_auth:
            deliverability_summary = (
                f"No inbox placement issues found in what this audit checked. "
                f"{_join_names(sorted(_assessed_auth))} "
                f"{'were' if len(_assessed_auth) > 1 else 'was'} assessed"
            ) + (
                "; the rest of the email authentication stack was outside the "
                "scope of this run." if _out_of_scope else "."
            )
        else:
            deliverability_summary = (
                "This audit did not assess email authentication, so it cannot speak to "
                "inbox placement."
            )

    # A lookup that never completed is not a clean bill of health. Without
    # this, the branch above names SPF, DKIM and DMARC as properly set up on
    # a run that never read them. Real findings are kept and annotated rather
    # than replaced, since a real finding still matters here.
    if auth_unavailable and not is_no_mail:
        caveat = (f"The {unread_names} {unread_verb} not complete, so that part of the "
                  "configuration was not assessed.")
        if deliverability_issues:
            deliverability_summary = f"{deliverability_summary} {caveat}"
        else:
            deliverability_summary = (
                f"The {unread_names} {unread_verb} not complete, so inbox placement "
                "could not be assessed. Nothing here says the configuration is good "
                "or bad, only that it was not read."
            )

    # Said last so it survives whichever branch above ran. Without it the
    # all-clear reads as covering DKIM, which this audit did not establish
    # either way.
    if dkim_unconfirmed and not is_no_mail:
        deliverability_summary += (
            # The search stopped early (out of time, or its lookups went
            # unanswered or failed): the reason is the search, not enumeration.
            " The DKIM selector search did not finish, so DKIM could not be confirmed. "
            if check_map.get("DKIM", {}).get("discovery") == "incomplete" else
            " DKIM could not be confirmed by probing, since a selector cannot be "
            "enumerated from DNS. "
        ) + (
            "Re-run the audit at dns-audit.com with the selector "
            "entered, or read the s= value from a message this domain sent, to settle it."
        )

    # Whether biggest_risk actually names a risk. The PDF frames it in fail red
    # unconditionally, which put a red "YOUR BIGGEST RISK RIGHT NOW" box around
    # "No urgent risks found" and around the neutral could-not-read message.
    if auth_unavailable and not _urgent:
        biggest_risk_severity = "unknown"
    elif risk_candidates:
        biggest_risk_severity = top.get("priority", "medium")
    else:
        biggest_risk_severity = "none"

    return {
        "verdict": verdict,
        "headline": headline,
        # The counts line under the headline is left out when the headline
        # already ends "Nothing to fix." or the audit could not rank anything
        # because a lookup failed. Computed once: the page had the rule and
        # the PDF did not, so the PDF printed "Nothing to fix. 1 OPTIONAL".
        "hide_counts": bool(
            biggest_risk_severity == "unknown"
            or (biggest_risk or "").startswith("This audit could not read")
            or re.search(r"Nothing to fix\.?$", headline or "")),
        "headline_state": headline_state,
        "headline_icon": headline_icon,
        "spoofing_protection": spoofing_protection,
        "dmarcbis_readiness": dmarcbis_readiness,
        "protocol_coverage": protocol_coverage,
        "biggest_risk": biggest_risk,
        "biggest_risk_detail": biggest_risk_detail,
        "biggest_risk_severity": biggest_risk_severity,
        "do_first": do_first,
        "has_record_builder": has_record_builder,
        "deliverability_summary": deliverability_summary,
    }


# ============================================================
# Email Security Roadmap (Prompt 11)
# ============================================================

def _spf_card_band(card: Dict) -> Optional[str]:
    """The SPF card's lookup band, from spf_deep. A payload built before the
    band existed carries only the count, so derive it from that."""
    deep = card.get("spf_deep") or {}
    if deep.get("lookup_band"):
        return deep["lookup_band"]
    if "lookup_count" in deep:
        return spf_lookup_band(deep["lookup_count"])
    return None


def _roadmap_fix_text(card: Dict) -> str:
    """A card's fix as plain text for a Priorities row. Some fixes carry
    <strong> markup for the card body; the row escapes what it shows."""
    from html import unescape
    fix = card.get("fix") or ""
    if not isinstance(fix, str):
        return ""
    # Stripping tags alone ran the paragraphs together: "Detected services:
    # ZendeskSuggested SPF record:v=spf1 ... ?allChange ?all to ~all". A
    # paragraph break ends a sentence, except after a record in <code>,
    # where a period would be copied with it.
    out: List[str] = []
    ended_in_code = False
    for para in re.split(r"(?:<br\s*/?>\s*){2,}", fix):
        text = re.sub(r"<br\s*/?>", " ", para)
        text = re.sub(r"\s+", " ", unescape(re.sub(r"<[^>]+>", "", text))).strip()
        if not text:
            continue
        if out and not ended_in_code and not out[-1].endswith((".", "!", "?", ":")):
            out[-1] += "."
        out.append(text)
        ended_in_code = bool(re.search(r"</code>\s*$", para))
    return " ".join(out)


def _edit_dmarc_record(record: Optional[str], set_tags: Optional[Dict[str, str]] = None,
                       remove=()) -> Optional[str]:
    """The record with only the named tags changed, in its own tag order.

    Every proposed record starts from one cleaned base: the published record
    without the tags RFC 9989 retired. Rows built from the raw record put
    them back, so on bbc.co.uk "Remove the tags RFC 9989 retired: pct, ri"
    was followed by an np row whose record had pct=100 and ri=86400 again,
    and following the rows in order undid the first one.

    A tag being set that is not in the record goes after p= and sp=, where
    np sits in the canonical order.

    pct below 100 is the exception. RFC 7489 receivers still honor it, so a
    row about np, sp or t that dropped pct=5 raised enforcement from 5% to
    all failing mail there, which the row never said (new.org). It stays
    unless this edit is the one that removes it, and _dmarc_pct_kept says so
    beside the record.
    """
    if not record:
        return None
    set_tags = dict(set_tags or {})
    removing = {t.lower() for t in remove}
    drop = removing | set(RFC9989_RETIRED_TAGS)
    kept_pct = None if "pct" in removing else _dmarc_pct_kept(record)
    if kept_pct is not None:
        drop.discard("pct")
    parts = []
    _seen: set = set()
    for part in record.split(";"):
        part = part.strip()
        if not part or "=" not in part:
            continue
        k, _, v = part.partition("=")
        k = k.strip().lower()
        if k in drop or k in _seen:
            continue
        _seen.add(k)
        if (k in ("sp", "np") and k not in set_tags
                and v.strip().lower() not in ("none", "quarantine", "reject")):
            # An sp or np that is not a policy word makes receivers treat
            # the whole record as p=none (RFC 9989 section 4.10.1). Every
            # proposed record carried it forward, so publishing the
            # suggestion left the record as it was (#351).
            continue
        if k in set_tags:
            v = set_tags.pop(k)
        elif k == "pct" and kept_pct is not None:
            v = str(kept_pct)  # pct=05 is kept as pct=5
        parts.append((k, v.strip()))
    for k, v in set_tags.items():
        after = max((i for i, (t, _) in enumerate(parts) if t in ("v", "p", "sp")), default=0)
        parts.insert(after + 1, (k, v))
    return "; ".join(f"{k}={v}" for k, v in parts)


def _dmarc_pct_kept(record: Optional[str]) -> Optional[int]:
    """The record's pct when it is below 100, else None. A proposed record
    keeps that value, and the row says so with _pct_kept_note."""
    raw = (_parse_record_tags(record or "").get("pct") or "").strip()
    # Digits only: "+5" or "5%" is malformed, and the validator says so.
    if not (raw.isascii() and raw.isdigit()):
        return None
    pct = int(raw)
    return pct if pct < 100 else None


def _pct_kept_note(record: Optional[str]) -> Optional[str]:
    pct = _dmarc_pct_kept(record)
    if pct is None:
        return None
    return plan_records.pct_kept_note(pct)


# ── Doc 92: plain row heads and who makes the change ──────
# Every plan row carries a plain_head (the consequence, in plain words, shown
# above the row's action) and a who (the party that would make the change).
# The action, impact and record fields are unchanged.
WHO_DNS_HOST = "Your DNS host"
WHO_EMAIL_PROVIDER = "Your email provider"
WHO_EMAIL_PLATFORM = "Your email platform"
WHO_MAIL_SERVER = "Whoever manages your mail server"
WHO_REPORT_RECEIVER = "The report receiver"
ROADMAP_WHO = (WHO_DNS_HOST, WHO_EMAIL_PROVIDER, WHO_EMAIL_PLATFORM,
               WHO_MAIL_SERVER, WHO_REPORT_RECEIVER)

# Who makes the change for a row built from a card's own fix text.
_ROW_WHO = {
    "DKIM": WHO_EMAIL_PROVIDER,
    "MTA-STS": WHO_MAIL_SERVER,
    "DANE": WHO_MAIL_SERVER,
}

# The plain head for a row built from a card's own fix text, by card status.
_FALLBACK_HEADS = {
    "DMARC": ("Your spoofing policy has a problem that needs fixing.",
              "Your spoofing policy works but could be stronger."),
    "SPF": ("Your approved sender list has a problem that needs fixing.",
            "Your approved sender list works but could be stronger."),
    "DKIM": ("Your email signatures have a problem that needs fixing.",
             "Your email signatures work but could be stronger."),
    "MX Records": ("The records that say where your mail arrives have a problem that needs fixing.",
                   "The records that say where your mail arrives could be stronger."),
    "Nameservers": ("Your DNS servers have a fault that can stop your mail and website from being found.",
                    "Your DNS servers work but could be more resilient."),
    "MTA-STS": ("Your encryption policy for incoming mail has a problem that needs fixing.",
                "Your encryption policy for incoming mail could be stronger."),
    "TLS-RPT": ("Your encryption failure report record has a problem that needs fixing.",
                "Your encryption failure report record could be stronger."),
    "BIMI": ("Your logo may not show in inboxes because of a problem with its record.",
             "Your logo record works but could be stronger."),
    "DNSSEC": ("The signatures on your DNS answers have a problem that needs fixing.",
               "The signatures on your DNS answers could be stronger."),
    "CAA": ("Your list of who can issue your web certificates has a problem that needs fixing.",
            "Your list of who can issue your web certificates could be stronger."),
    "DANE": ("Your mail server certificate check has a problem that needs fixing.",
             "Your mail server certificate check could be stronger."),
    "Certificate Transparency": ("The certificates issued for your domain need a look.",
                                 "The certificates issued for your domain are worth a look."),
}

_NS_TRANSIENT_HEAD = ("Your DNS servers gave different versions of your records. This "
                      "usually clears within hours. If it lasts a day, ask your DNS host.")
# A mismatch that has already lasted (usp.br, on a 2018 serial) is not
# clearing, and the head does not say it will.
_NS_PERSISTENT_HEAD = ("Your DNS servers disagree about your records. Ask your DNS host to "
                       "check that every server gets updates.")

_COUNT_WORDS = ("Zero", "One", "Two", "Three", "Four", "Five", "Six", "Seven", "Eight",
                "Nine", "Ten")


def _count_word(n: int) -> str:
    return _COUNT_WORDS[n] if 0 <= n < len(_COUNT_WORDS) else str(n)


def _fallback_head(protocol: str, status: Optional[str]) -> str:
    heads = _FALLBACK_HEADS.get(protocol)
    if heads:
        return heads[0] if status == "fail" else heads[1]
    if status == "fail":
        return "Something here has a problem that needs fixing."
    return "Something here could be stronger."


def _ns_serial_only(card: Optional[Dict]) -> bool:
    """The Nameservers card's only finding is an SOA serial mismatch, which is
    usually a zone change still propagating."""
    bad = [d.get("text", "") for d in (card or {}).get("details", [])
           if d.get("type") in ("error", "warning")]
    return bool(bad) and all("SOA serial" in t for t in bad)


def _ns_serial_head(card: Dict) -> str:
    if (card or {}).get("soa_mismatch", {}).get("persistent"):
        return _NS_PERSISTENT_HEAD
    return _NS_TRANSIENT_HEAD


def _ns_serial_transient(card: Optional[Dict]) -> bool:
    """The card's only finding is a serial mismatch that may still be
    propagating. Such a row is kept in the plan and never put first."""
    return _ns_serial_only(card) and not (card or {}).get("soa_mismatch", {}).get("persistent")


def _serial_date(serial: int) -> Optional[datetime]:
    """The date in a YYYYMMDDnn serial (RFC 1912 section 2.2), or the time
    in a Unix time serial, else None. The day is not required to be valid:
    usp.br publishes 2018085061, which still reads as August 2018."""
    text = str(serial)
    now = datetime.now(timezone.utc)
    if len(text) == 10:
        year, month = int(text[:4]), int(text[4:6])
        if 1990 <= year <= now.year + 1 and 1 <= month <= 12:
            day = min(max(int(text[6:8]), 1), 28)
            return datetime(year, month, day, tzinfo=timezone.utc)
    if 10 ** 9 <= serial <= now.timestamp() + 86400:
        return datetime.fromtimestamp(serial, tz=timezone.utc)
    return None


def _soa_mismatch_persistent(serials: List[int]) -> bool:
    """True when the nameservers' serials say the mismatch is not a change
    still propagating: the newest serial is dated more than 30 days ago,
    the serials are 30 days apart, or the values look unrelated."""
    values = sorted(set(serials))
    if len(values) < 2:
        return False
    lo, hi = values[0], values[-1]
    d_lo, d_hi = _serial_date(lo), _serial_date(hi)
    if d_lo and d_hi:
        if (datetime.now(timezone.utc) - d_hi).days > 30:
            return True
        return (d_hi - d_lo).days > 30
    if d_lo or d_hi or len(str(lo)) != len(str(hi)):
        return True
    return hi - lo > 10000


# Health reasons that lower enforcement, restated as something to do.
_ATTENTION_ROWS = {
    "Test mode weakens reject": (
        "Remove t=y so p=reject applies in full",
        "With t=y, RFC 9989 receivers apply quarantine instead of reject."),
    "Test mode weakens np=reject": (
        "Remove t=y so np=reject applies in full",
        "With t=y, RFC 9989 receivers apply np one level lower."),
}


def _dkim_row_records(item: Dict, dkim: Dict, domain: str) -> List[Dict]:
    """One record per selector the row names. Edits the published key where
    the fix is a tag change; a new key comes from the provider."""
    kind = item["_kind"]
    sels = dkim_selector_records(dkim)
    out = []
    for sel in item.get("_selectors") or []:
        if kind == "dkim_unregistered":
            out.append(plan_records.record(
                "delete", "CNAME", f"{sel['selector']}._domainkey.{domain}",
                current=sel.get("cname_target"),
                note=(f"The target it points at is not registered, so nothing can sign through "
                      f"it. If a service still signs with selector {sel['selector']}, ask it "
                      "for a new selector first.")))
            continue
        name = f"{sel}._domainkey.{domain}"
        info = sels.get(sel) or {}
        cur = info.get("record") or ""
        if info.get("cname_target"):
            out.append(plan_records.record(
                "replace", "TXT", name, value_from=(
                    f"The service your CNAME points at publishes this key, at "
                    f"{info['cname_target']}. Ask it to fix the key; your zone holds only "
                    "the CNAME, which stays as it is.")))
            continue
        edit: Optional[Dict[str, Any]] = None
        if kind == "dkim_version":
            edit = {"set": {"v": "DKIM1"}, "first": "v"}
        elif kind == "dkim_vorder":
            edit = {"first": "v"}
        elif kind == "dkim_email":
            edit = {"remove": ["s"]}
        elif kind == "dkim_sha1":
            edit = {"set": {"h": "sha256"}}
        elif kind == "dkim_test":
            _flags = [f.strip() for f in dict(plan_records.parse_tags(cur)).get("t", "").split(":")
                      if f.strip() and f.strip().lower() != "y"]
            edit = {"set": {"t": ":".join(_flags)}} if _flags else {"remove": ["t"]}
        if edit and cur:
            edit = {"kind": "tags", "base": cur, "set": edit.get("set") or {},
                    "remove": edit.get("remove") or [], "first": edit.get("first")}
            value = plan_records.edit_tag_list(cur, edit["set"], edit["remove"], first=edit["first"])
            note = ("Only the changed tag differs from the published key, and p= is unchanged. "
                    "If your email provider manages this record, make the change there.")
            if kind == "dkim_sha1":
                note += " Your provider must sign with rsa-sha256, which every current provider does."
            out.append(plan_records.record("replace", "TXT", name, value, note=note, edit=edit))
            continue
        if kind == "dkim_weak":
            vf = ("Your email provider. Generate a 2048-bit key in its admin console and it "
                  "gives you the value. Some providers rotate by giving you a new selector "
                  "instead; publish that one, and remove this one once mail is signed with it.")
        else:
            vf = ("Your email provider. Republish the key from its admin console; the value "
                  "has to be the one its signing server holds the private key for.")
        out.append(plan_records.record("replace", "TXT", name, value_from=vf))
    return out


def _attach_plan_records(items: List[Dict], check_map: Dict[str, Dict], domain: str,
                         now: Optional[datetime] = None,
                         staged: Optional[Dict] = None) -> None:
    """Give each row the records it asks for (plan_records.py). A value DNS
    cannot tell us is None, with who supplies it. Every record is named
    under the domain, so without one no row gets records."""
    if not domain:
        return
    dmarc = check_map.get("DMARC", {})
    spf = check_map.get("SPF", {})
    dkim = check_map.get("DKIM", {})
    mta_sts = check_map.get("MTA-STS", {})
    tls_rpt = check_map.get("TLS-RPT", {})
    bimi = check_map.get("BIMI", {})
    mx_card = check_map.get("MX Records", {})
    mx_hosts = plan_records.mx_hosts_from_card(mx_card)
    _cur_dmarc = dmarc.get("record") if dmarc.get("status") != "unavailable" else None
    R = plan_records.record
    for item in items:
        kind = item.get("_kind")
        proto: Any = item.get("protocol")
        recs: List[Dict] = []
        if proto == "DMARC" and item.get("record"):
            host = item.get("host") or f"_dmarc.{domain}"
            edit = item.get("_dmarc_edit")
            recs.append(R("replace" if _cur_dmarc else "add", "TXT", host, item["record"],
                          note=item.get("host_note"),
                          edit=({"kind": "dmarc", "base": _cur_dmarc,
                                 "set": dict(edit.get("set") or {}),
                                 "remove": list(edit.get("remove") or [])}
                                if edit and _cur_dmarc else None)))
        elif kind == "dmarc_unauth":
            recs.append(R("add", "TXT", item["_auth_host"], "v=DMARC1", by=item["_by"],
                          note=(f"The administrator of {item['_by']} publishes this, in that "
                                "domain's zone, not yours.")))
        elif kind == "dmarc_multi":
            recs.append(R("replace", "TXT", item.get("host") or f"_dmarc.{domain}", value_from=(
                "Your choice of the one to keep. Delete every other TXT record at this name; "
                "the published records are listed in the plan row.")))
        elif kind in ("dmarc_enforce", "dmarc_reject"):
            _host = item.get("host") or f"_dmarc.{domain}"
            _exact = (staged_path.record_for(staged, _cur_dmarc, _edit_dmarc_record)
                      if staged and _cur_dmarc and staged.get("set_p") else None)
            if _exact:
                # The next stage, as the exact record. It is an edit of the
                # published one, so another row's edit to the same record is
                # folded into it rather than undone.
                staged["record"] = _exact
                recs.append(R("replace", "TXT", _host, _exact, enforcing=True,
                              note=staged["condition"],
                              edit={"kind": "dmarc", "base": _cur_dmarc,
                                    "set": {"p": staged["set_p"]},
                                    "remove": staged_path.tags_removed(_cur_dmarc)}))
            else:
                recs.append(R("replace", "TXT", _host, enforcing=True, value_from=(
                    "Your DMARC reports. Change p=none to p=quarantine once they show every "
                    "service that sends as you passing DMARC; the rest of the record stays.")))
        elif kind == "spf_missing" and not spf.get("fix_records"):
            recs.append(plan_records.spf_missing_record(domain, mx_card.get("providers") or []))
        elif kind == "spf_multiple":
            _multi = spf.get("multiple_records") or []
            merged = plan_records.spf_merge(_multi)
            if merged:
                note = (f"Delete the {len(_multi)} v=spf1 records at {domain} and publish this "
                        "one in their place. It keeps every mechanism they evaluate, and "
                        "the strictest all among them.")
                note += (" The services it includes count their own lookups on top of the "
                         "terms in it; the recheck after you publish shows the total.")
                recs.append(R("replace", "TXT", domain, merged, note=note))
            else:
                recs.append(R("replace", "TXT", domain, value_from=(
                    "You: the records cannot be merged as they stand (one uses redirect= "
                    "or exp=, authorizes every server, or has a syntax error), so what to "
                    "keep is a choice. Publish one v=spf1 record listing every service "
                    "that sends as you.")))
        elif kind == "spf_plus_all" and spf.get("record"):
            # The record offered under "Remove X" must not contain X, and
            # must not be one this tool fails for the same reason (#338).
            _open = spf.get("open_terms") or []
            _nested = [o for o in _open if o.get("via")]
            fixed = None
            # A union opening is several ranges: spf_close compares single
            # tokens and would leave the remaining ranges open, so the
            # manual fallback applies instead of an exact record.
            if not _nested and not any(o.get("union") for o in _open):
                fixed = plan_records.spf_close(
                    spf["record"], _open[0].get("term") if _open else None)
                for _o in _open[1:]:
                    fixed = fixed and plan_records.spf_close(fixed, _o.get("term"))
            # Senders this audit detected and the record does not name keep
            # passing once +all is gone, so they go in ahead of the all.
            _keep = [i for i in spf.get("detected_includes") or []
                     if fixed and i.lower() not in fixed.lower().split()]
            if fixed and _keep:
                _t = fixed.split()
                _at = next((k for k, t in enumerate(_t) if plan_records._is_all(t)), len(_t))
                fixed = " ".join(_t[:_at] + _keep + _t[_at:])
            if fixed:
                _named = spf.get("detected_senders") or []
                _note = ("Before you publish, check every service that sends as you is in the "
                         "record: mail from a server it does not list will fail SPF.")
                if _keep and _named:
                    _note = (f"This record adds {' '.join(_keep)} for "
                             f"{', '.join(_named)}, which this audit found sending as you. "
                             + _note)
                recs.append(R("replace", "TXT", domain, fixed, note=_note))
            else:
                recs.append(R("replace", "TXT", domain, value_from=(
                    "You: no exact record can be offered, because taking out what opens "
                    "this one leaves the list of your real senders to decide. Publish a "
                    "v=spf1 record naming only the services that send as you, ending ~all "
                    "or -all.")))
        elif kind == "spf_lookups":
            recs.append(R("replace", "TXT", domain, value_from=(
                "You and your senders. No single record fixes this: remove the include: of "
                "each service you no longer use, or ask a sender for a narrower include. "
                "The value depends on which services you keep.")))
        elif kind == "card_fix" and proto == "SPF" and spf.get("record"):
            if spf.get("suggested_record"):
                # The card's own suggestion: the detected senders added and
                # the ending fixed, in one record.
                recs.append(R("replace", "TXT", domain, spf["suggested_record"], note=(
                    "The record the SPF card suggests: your published terms, the "
                    "services this audit found sending as you, and ~all at the end.")))
            elif plan_records._first_all(spf["record"]) == "?all":
                recs.append(R("replace", "TXT", domain,
                              plan_records.spf_replace_all(spf["record"], "~"), note=(
                                  "?all tells receivers nothing. ~all marks mail from servers "
                                  "the record does not list; check every sender is in it first.")))
        elif kind and kind.startswith("dkim_"):
            recs.extend(_dkim_row_records(item, dkim, domain))
        elif kind == "mta_sts_absent":
            recs.extend(plan_records.mta_sts_new(domain, mx_hosts, now))
        elif kind == "card_fix" and proto == "MTA-STS" and mta_sts.get("enforce_ready"):
            recs.extend(plan_records.mta_sts_enforce(domain, mta_sts, mx_hosts, now))
        elif kind == "tls_rpt_absent":
            recs.append(R("add", "TXT", f"_smtp._tls.{domain}",
                          f"v=TLSRPTv1; rua=mailto:tls-reports@{domain}", note=(
                              f"Replace tls-reports@{domain} with the mailbox or report service "
                              "that should receive the reports. They arrive as JSON, one a day "
                              "from each sender that supports TLS-RPT.")))
        elif kind == "tls_rpt_fail":
            _rua: Any = re.search(r"rua\s*=\s*([^;\s]+(?:,[^;\s]+)*)", tls_rpt.get("record") or "", re.I)
            _ok = _rua and all(u.strip().lower().startswith(("mailto:", "https:"))
                               for u in _rua.group(1).split(","))
            if _ok:
                recs.append(R("replace", "TXT", f"_smtp._tls.{domain}",
                              f"v=TLSRPTv1; rua={_rua.group(1)}",
                              note="The reporting address is the one already published."))
            else:
                recs.append(R("replace", "TXT", f"_smtp._tls.{domain}", value_from=(
                    "You: the address that should receive the reports, as "
                    "v=TLSRPTv1; rua=mailto:<address>. It needs a mailto: or https: address.")))
        elif kind == "bimi" and bimi.get("record"):
            _tags = dict(plan_records.parse_tags(bimi["record"]))
            if not _tags.get("a"):
                _logo = _tags.get("l") or "<logo URL>"
                recs.append(R("replace", "TXT", f"default._bimi.{domain}", value_from=(
                    "Your certificate issuer. A VMC or CMC comes with the URL for a=, and the "
                    f"record then reads v=BIMI1; l={_logo}; a=<certificate URL>.")))
        # A card that offers its own records (null MX, null SPF) lends them to
        # a row that has none.
        if not recs:
            _card = check_map.get(proto, {})
            for fr in _card.get("fix_records") or []:
                recs.append(R("add", fr.get("type", "TXT"), fr.get("host", ""),
                              fr.get("value") or fr.get("suggested"),
                              value_from=None if (fr.get("value") or fr.get("suggested"))
                              else "Your DNS host.", note=fr.get("comment")))
        if recs:
            item["records"] = recs
    _finish_plan_records(items, check_map, domain)


def _published_values(check_map: Dict[str, Dict], domain: str) -> Dict[tuple, str]:
    """(type, lowercased name) -> the value published now, for the names a
    replace can touch. A check that did not complete publishes nothing here."""
    out: Dict[tuple, str] = {}

    def put(host, card):
        rec = card.get("record") if card.get("status") != "unavailable" else None
        if rec:
            out[("TXT", host.lower())] = rec

    put(domain, check_map.get("SPF", {}))
    put(f"_dmarc.{domain}", check_map.get("DMARC", {}))
    put(f"_smtp._tls.{domain}", check_map.get("TLS-RPT", {}))
    put(f"_mta-sts.{domain}", check_map.get("MTA-STS", {}))
    put(f"default._bimi.{domain}", check_map.get("BIMI", {}))
    for sel, info in plan_records.dkim_selector_records(check_map.get("DKIM", {})).items():
        if info.get("record") and not info.get("cname_target"):
            out[("TXT", f"{sel}._domainkey.{domain}".lower())] = info["record"]
    return out


_INVENTED_RUA = re.compile(r"mailto:(?:dmarc|tls)-reports@([^;\s,]+)", re.I)


def _finish_plan_records(items: List[Dict], check_map: Dict[str, Dict], domain: str) -> None:
    """Two things every record gets once the rows are built. A replace shows
    the value it replaces. A report address the builders made up
    (dmarc-reports@, tls-reports@) becomes the marked placeholder, so the
    block never offers an address nobody confirmed; an address the domain
    already publishes in its rua is kept."""
    published = _published_values(check_map, domain)
    # Addresses the domain publishes now, in its DMARC or TLS-RPT record, are
    # real ones and stay as they are.
    _own = {a.lower() for v in published.values() for a in
            re.findall(r"mailto:[^;\s,]+", v or "", re.I)}

    def _swap(text):
        return _INVENTED_RUA.sub(
            lambda m: m.group(0) if m.group(0).lower() in _own
            else plan_records.rua_placeholder(m.group(1)), text)

    dmarc_multi = check_map.get("DMARC", {}).get("multiple_records") or []
    spf_multi = check_map.get("SPF", {}).get("multiple_records") or []
    for item in items:
        for rec in item.get("records") or []:
            if rec["op"] == "replace" and not rec.get("current"):
                cur = published.get((rec["type"], rec["host"].lower()))
                if rec["host"].lower() == f"_dmarc.{domain}".lower() and len(dmarc_multi) > 1:
                    cur = "\n".join(dmarc_multi)
                elif rec["host"].lower() == domain.lower() and len(spf_multi) > 1:
                    cur = "\n".join(spf_multi)
                if cur:
                    rec["current"] = cur
            # A merged edit rebuilds the value from its tags, so they are
            # cleaned too.
            _set = (rec.get("edit") or {}).get("set") or {}
            for k, v in list(_set.items()):
                if v:
                    _set[k] = _swap(v)
            val = rec.get("value")
            if val and _swap(val) != val:
                rec["value"] = _swap(val)
                rec["placeholder"] = True
            if plan_records.has_placeholder(rec.get("value")):
                # The page adds its own line about the placeholder, so the
                # builders' "Replace ... with the mailbox" sentence would say it
                # twice, or name the address just removed.
                _kept = re.sub(r"Replace (?:(?:dmarc|tls)-reports@\S+|"
                               + plan_records.RUA_PLACEHOLDER + r") with the mailbox or report "
                               r"service[^.]*\.\s*", "", rec.get("note") or "").strip()
                rec["note"] = _kept or None


def build_security_roadmap(checks: List[Dict], is_no_mail: bool = False,
                           has_mx: bool = True, domain: str = "",
                           scope: Optional[str] = None,
                           now: Optional[datetime] = None,
                           vendors: Optional[List[Dict]] = None) -> Dict:
    """Synthesize all check results into a prioritized action plan.

    Takes the transformed checks list and returns a roadmap with
    4 priority tiers: critical, high, medium, low.
    """
    items: List[Dict] = []
    check_map = {c.get("name", ""): c for c in checks}

    dmarc = check_map.get("DMARC", {})
    spf = check_map.get("SPF", {})
    dkim = check_map.get("DKIM", {})
    mta_sts = check_map.get("MTA-STS", {})
    tls_rpt = check_map.get("TLS-RPT", {})
    dane = check_map.get("DANE", {})
    # The audited domain, for the report address the rua row proposes. A
    # caller that does not pass it gets it from the record builder's host.
    if not domain:
        _deploy_host = ((((dmarc.get("tag_breakdown") or {}).get("record_builder") or {})
                         .get("deploy") or {}).get("host") or "")
        if _deploy_host.startswith("_dmarc."):
            domain = _deploy_host[len("_dmarc."):]

    # A DMARC record that is published and broken (not missing, not two
    # records, which have rows of their own). Rows about the policy inside
    # it "covered" the protocol, so the card's own fix never reached the plan
    # and the np row offered a record that kept the fault (#362).
    _dmarc_broken_row = None
    # An invalid sp= or np= beside a valid rua: receivers treat the record as
    # p=none, and the only row was a low one with no record (#351).
    # A subdomain inheriting the record gets the same row, aimed at the
    # parent by the inherited block below (#463). Only sp applies to a name
    # that exists, so np is left to the organizational audit.
    _inh_sp = bool(dmarc.get("inherited_from") and dmarc.get("status") == "warn")
    if ((dmarc.get("pill_label") == "Recovery" and dmarc.get("status") == "warn") or _inh_sp) \
            and dmarc.get("record") and domain:
        _rec_tags = _parse_record_tags(dmarc["record"])
        _bad = [t for t in (("sp",) if _inh_sp else ("sp", "np")) if t in _rec_tags
                and _rec_tags[t].lower() not in ("none", "quarantine", "reject")]
        if _bad and _rec_tags.get("p", "").lower() in ("none", "quarantine", "reject"):
            _names = " and ".join(f"{t}={_rec_tags[t]}" for t in _bad)
            items.append({
                "priority": "high", "protocol": "DMARC", "_kind": "dmarc_invalid_tag",
                "action": f"Remove the invalid {_names} from your DMARC record",
                "plain_head": ("One value in your DMARC record is not valid, so receivers "
                               "treat the whole record as p=none."),
                "impact": (f"With {_names} in the record, receivers apply p=none whatever "
                           "p= says (RFC 9989 section 4.10.1), so forged mail is not blocked."),
                "who": WHO_DNS_HOST,
                "record": _edit_dmarc_record(dmarc["record"]),
                "_dmarc_edit": {"remove": _bad},
            })
    if (dmarc.get("status") == "fail" and dmarc.get("record")
            and dmarc.get("pill_label") != "Missing" and not dmarc.get("multiple_records")):
        _repaired = plan_records.dmarc_repair(dmarc["record"])
        _dmarc_broken_row = {
            "priority": "critical", "protocol": "DMARC", "_kind": "dmarc_broken",
            "action": (_roadmap_fix_text(dmarc) or "Fix the error in your DMARC record"),
            "plain_head": "Your DMARC record has an error, so receivers may ignore it.",
            "who": WHO_DNS_HOST,
            "impact": ("A record receivers cannot read is treated as no record, so "
                       "forged mail is not blocked and no reports are sent."),
        }
        if _repaired and domain:
            _dmarc_broken_row["host"] = f"_dmarc.{domain}"
            _dmarc_broken_row["record"] = _repaired
            _dmarc_broken_row["host_note"] = (
                "The record as published, with the fault taken out. Check it reads "
                "as you intend before you publish.")
        items.append(_dmarc_broken_row)

    # ── Critical ────────────────────────────────────────────
    if dmarc.get("status") == "fail" and dmarc.get("pill_label") == "Missing":
        _missing_row = {"priority": "critical", "protocol": "DMARC",
                        "action": "Publish a DMARC record",
                        "plain_head": "Receiving mail servers have no instruction for mail that fails your authentication checks.",
                        "who": WHO_DNS_HOST,
                        "impact": "Receivers have no policy for mail that fails authentication, and you get no reports about who is sending as you."}
        # A registry's policy sits above this name. The row says whose it is,
        # and the record it offers is for the owner's own domain: nothing in
        # it names the registry's host or an address there.
        _registry = dmarc.get("registry_policy") or {}
        _first = (dmarc.get("record_builder") or {})
        _first_rec = _first.get("recommended_record")
        _first_host = (_first.get("deploy") or {}).get("host") or ""
        if not _registry.get("suffix") and _first_rec and _first_host.startswith("_dmarc."):
            _missing_row["host"] = _first_host
            _missing_row["record"] = _first_rec
            _missing_row["host_note"] = (
                f"Replace {plan_records.RUA_PLACEHOLDER} with the mailbox or "
                "report service that should receive the reports.")
        if _registry.get("suffix"):
            _sfx = _registry["suffix"]
            _builder = dmarc.get("record_builder") or {}
            _rec = _builder.get("recommended_record")
            _host = (_builder.get("deploy") or {}).get("host") or ""
            _owner = _host[len("_dmarc."):] if _host.startswith("_dmarc.") else ""
            _missing_row["plain_head"] = ("Your domain has no DMARC record of its own. The "
                                          f"policy found above it belongs to the {_sfx} registry.")
            _missing_row["impact"] = (f"The policy at {_sfx} belongs to the {_sfx} registry, and "
                                      "only receivers on RFC 9989 apply it. Receivers on RFC 7489 "
                                      "find no policy for your domain, and nobody sends you reports.")
            if _owner and _rec:
                _missing_row["host"] = f"_dmarc.{_owner}"
                _missing_row["record"] = _rec
                _missing_row["host_note"] = (
                    f"Replace {plan_records.RUA_PLACEHOLDER} with the mailbox or report service that "
                    f"should receive the reports. The record at {_sfx} is the registry's, and "
                    "you cannot change it.")
        items.append(_missing_row)

    # More than one DMARC record: receivers ignore them all, so this is the
    # same tier as having none, and no row below may read either record as
    # the policy (the card carries no single record for them to read).
    _dmarc_multi = dmarc.get("multiple_records") if dmarc.get("status") == "fail" else None
    if _dmarc_multi:
        _n_multi = len(_dmarc_multi)
        items.append({"priority": "critical", "protocol": "DMARC", "_kind": "dmarc_multi",
                      "action": ("Remove the duplicate DMARC record" if _n_multi == 2
                                 else "Remove the duplicate DMARC records"),
                      "plain_head": ("Your spoofing policy is published more than once, so "
                                     "receivers ignore all of it."),
                      "who": WHO_DNS_HOST,
                      "impact": "Receivers ignore every DMARC record when more than one is "
                                "published, so no DMARC policy applies to this domain.",
                      "what_note": (f"These {_n_multi} records are published: "
                                    + _join_names([f'"{r}"' for r in _dmarc_multi])
                                    + ". Delete all but one, keeping the one with the "
                                      "policy and reporting address you want.")})

    if spf.get("status") == "fail" and spf.get("pill_label") == "Missing":
        items.append({"priority": "critical", "protocol": "SPF", "_kind": "spf_missing",
                      "action": "Publish an SPF record",
                      "plain_head": "Receivers cannot check which servers may send mail as you.",
                      "who": WHO_DNS_HOST,
                      "impact": "No SPF record means receivers cannot verify your authorized mail servers."})

    # More than one v=spf1 record is a PermError for every message, so it belongs
    # at the same tier as having none. It reaches the roadmap under its own pill
    # rather than "Missing", which is why it used to contribute nothing here.
    if spf.get("pill_label") == "Multiple records":
        items.append({"priority": "critical", "protocol": "SPF", "_kind": "spf_multiple",
                      "action": "Merge the duplicate SPF records into one",
                      "plain_head": "Your approved sender list is published twice, so receivers ignore both.",
                      "who": WHO_DNS_HOST,
                      "impact": "Receivers return PermError and evaluate neither record. SPF fails for every message."})

    # +all in SPF
    # Keyed on the all the engine evaluates (first all only, case folded, a
    # bare all read as +all), not on the record text: "-all +all" and
    # "exp=why+all.example" are not open, and "all" and "+ALL" are (#344).
    if spf.get("record") and plan_records._first_all(spf["record"]) == "+all":
        items.append({"priority": "critical", "protocol": "SPF", "_kind": "spf_plus_all",
                      "action": "Remove +all from your SPF record",
                      "plain_head": "Your approved sender list lets any server on the internet send as you.",
                      "who": WHO_DNS_HOST,
                      "impact": "+all authorizes every server on the internet to send as your domain."})
    elif spf.get("open_terms"):
        # The same opening one include down, or a range of every address.
        _o = spf["open_terms"][0]
        _name = _o.get("via") or _o.get("term")
        items.append({"priority": "critical", "protocol": "SPF", "_kind": "spf_plus_all",
                      "action": f"Remove {_name} from your SPF record",
                      "plain_head": "Your approved sender list lets any server on the internet send as you.",
                      "who": WHO_DNS_HOST,
                      "impact": (f"{_name} authorizes every server on the internet to send as "
                                 "your domain, so SPF and DMARC pass for forged mail.")})

    # No rua at any policy.
    #
    # Not critical. rua is OPTIONAL in RFC 7489 section 6.3 and in RFC 9989, so
    # a record without it is compliant, and at an enforcing policy the domain
    # is doing the thing that stops spoofing. Ranking it critical put "Add
    # aggregate reporting" in the biggest-risk slot of a domain rejecting every
    # failing message, ahead of anything about the spoofing the report is
    # supposed to be about. It is a real gap and it stays on the roadmap; it is
    # a high, and it does not outrank a policy that is not enforcing.
    tb = dmarc.get("tag_breakdown", {})
    if tb:
        cw = tb.get("config_warnings", [])
        for w in cw:
            # Matched on the title. The warning is advisory at every policy,
            # and the row is high either way.
            if w.get("title") == "No aggregate reporting":
                # Doc 92: the top action had nothing to paste. The record is the
                # published one with a report address added, at the domain the
                # record lives at (the parent, for an inherited record).
                _rua_home = dmarc.get("inherited_from") or domain
                _rua_addr = (f"{plan_records.RUA_PLACEHOLDER}@{_rua_home}"
                             if _rua_home else None)
                _rua_row: Dict[str, Any] = {"priority": "high", "protocol": "DMARC",
                            "action": "Add aggregate reporting (rua=)",
                            "plain_head": "You get no reports on who sends mail as you.",
                            "who": WHO_DNS_HOST,
                            "impact": "You cannot see who is sending as your domain or "
                                      "whether their mail is passing authentication, so a "
                                      "legitimate sender that starts failing goes unnoticed."}
                _rua_record = (_edit_dmarc_record(dmarc.get("record"), {"rua": f"mailto:{_rua_addr}"})
                               if _rua_addr and dmarc.get("status") != "unavailable" else None)
                if _rua_record:
                    _rua_row["record"] = _rua_record
                    _rua_row["_dmarc_edit"] = {"set": {"rua": f"mailto:{_rua_addr}"}}
                    _rua_row["host_note"] = (f"Replace {plan_records.RUA_PLACEHOLDER} with the "
                                             f"mailbox or report service that should receive "
                                             f"the reports.")
                items.append(_rua_row)
                break

    # ── High ────────────────────────────────────────────────
    # Missing p= with rua: both RFC 7489 (section 6.6.3) and RFC 9989
    # (section 4.10.1) treat the record as p=none, so it works; the row asks
    # for the tag so the record says what it means.
    if tb:
        for w in cw:
            if w.get("title") == "Missing p= tag":
                _p_rec = (_edit_dmarc_record(dmarc.get("record"), {"p": "none"})
                          if dmarc.get("status") != "unavailable" else None)
                items.append({"priority": "high", "protocol": "DMARC",
                              **({"record": _p_rec, "_dmarc_edit": {"set": {"p": "none"}}}
                                 if _p_rec else {}),
                              "action": "Add a p= tag to the DMARC record",
                              "plain_head": ("Your DMARC record does not state its policy, so "
                                             "receiving mail servers treat it as p=none."),
                              "who": WHO_DNS_HOST,
                              "impact": "This record has no p= tag. Because it has a report address, receiving mail servers treat it as p=none. Add p= so the record states its policy."})
                break

    # A report destination outside the domain that has not published its
    # authorization record. The card fails for it, and the fallback below
    # skips any protocol that already has a row, so without this the plan
    # never said how to fix it. One row per receiving domain.
    _unauth_by_domain: Dict[str, List[Dict]] = {}
    for _d in dmarc.get("unauthorized_reports") or []:
        _unauth_by_domain.setdefault(_d["domain"], []).append(_d)
    for _rd, _dests in _unauth_by_domain.items():
        _addrs = _join_names(sorted({d["address"] for d in _dests}))
        _auth_host = _dests[0]["auth_host"]
        _own = _auth_host.split("._report._dmarc.", 1)[0]
        items.append({"priority": "high", "protocol": "DMARC",
                      "_kind": "dmarc_unauth", "_auth_host": _auth_host, "_by": _rd,
                      "action": f"Have {_rd} authorize the DMARC reports sent to it",
                      "plain_head": (f"Reports you asked for are dropped, because {_rd} has "
                                     "not agreed to receive them."),
                      "who": WHO_REPORT_RECEIVER,
                      "impact": f"{_rd} has not published the record that accepts this "
                                f"domain's reports, so receivers drop the reports sent "
                                f"to {_addrs}.",
                      "what_note": f"Ask the administrator of {_rd} to publish a TXT record at "
                                   f"{_auth_host} with the value v=DMARC1 (RFC 9990 section 4). "
                                   f"Or point rua= at an address at {_own} instead."})

    # The staged DMARC path (staged_path.py): the next stage only, from the
    # DMARC card and the sender map. Rules, not a model: the same audit gives
    # the same words every time.
    staged = staged_path.build(domain, dmarc, scope, INBOX_SCOPES, vendors,
                               sendermap_adapter.spf_include, _edit_dmarc_record)

    # p=none with rua (monitoring)
    health = tb.get("health", {}) if tb else {}
    # Doc 92: p=none without rua grades "attention", not "monitoring", and
    # used to get no row about the policy at all.
    _p_none = (_parse_record_tags(dmarc.get("record") or "").get("p", "").strip().lower() == "none"
               if dmarc.get("status") != "unavailable" else False)
    # Doc 104: enforcement is the spoofing question, so Email Deliverability
    # does not ask for it.
    if scope not in INBOX_SCOPES and (
            health.get("status") == "monitoring"
            or (health.get("status") == "attention" and _p_none)):
        items.append({"priority": "high", "protocol": "DMARC", "_kind": "dmarc_enforce",
                      "action": "Progress from p=none to enforcement",
                      "plain_head": "Your settings do not ask receivers to block forged mail yet.",
                      "who": WHO_DNS_HOST,
                      "impact": "Nothing is blocked yet, and every receiver is making its own call on mail that fails."})

    # Stage 3 of the path: p=quarantine to p=reject. Low and optional, like
    # the other rows on a policy that already works; the record it carries
    # lands in the change set like any other.
    if staged and staged["stage"] == "reject":
        items.append({"priority": "low", "protocol": "DMARC", "_kind": "dmarc_reject",
                      "action": "Progress from p=quarantine to p=reject",
                      "plain_head": "Optional: your policy sends failing mail to spam, and reject would refuse it.",
                      "who": WHO_DNS_HOST,
                      "impact": "Quarantine already protects your domain. Reject is the last stage, and it is safe only once your reports show every legitimate sender passing."})

    # A DKIM selector CNAME into an unregistered domain: anyone can register
    # it and sign mail as this domain.
    _dkim_unreg = [d for d in dkim.get("dangling_selectors") or []
                   if d.get("status") == "unregistered"]
    if _dkim_unreg:
        items.append({"priority": "critical", "protocol": "DKIM",
                      "_kind": "dkim_unregistered", "_selectors": _dkim_unreg,
                      "action": ("Remove the DKIM record that points at an unregistered domain"
                                 if len(_dkim_unreg) == 1 else
                                 f"Remove the {len(_dkim_unreg)} DKIM records that point at unregistered domains"),
                      "plain_head": ("A signing record points at a domain anyone can buy. Whoever "
                                     "buys it can sign mail that passes as yours."),
                      "who": WHO_DNS_HOST,
                      "impact": ", ".join(f"{d['selector']}._domainkey -> {d['cname_target']}"
                                          for d in _dkim_unreg)})

    # Doc 94: key records receivers discard or ignore. Each is critical, the
    # same tier as an h= without sha256: every signature made with the key
    # fails at every receiver.
    def _one_or_many(keys, one, many):
        return one if len(keys) == 1 else f"{_count_word(len(keys))} {many}"
    _dup_tags = dkim.get("dkim_duplicate_tags") or []
    if _dup_tags:
        items.append({"priority": "critical", "protocol": "DKIM",
                      "_kind": "dkim_dup", "_selectors": _dup_tags,
                      "action": f"Remove the repeated tag from DKIM key {', '.join(_dup_tags)}",
                      "plain_head": _one_or_many(
                          _dup_tags,
                          "One of your email signing keys repeats a setting, which makes the "
                          "whole record invalid, so its signatures always fail.",
                          "of your email signing keys repeat a setting, which makes each whole "
                          "record invalid, so their signatures always fail."),
                      "who": WHO_EMAIL_PROVIDER,
                      "impact": "RFC 6376 section 3.2: if a tag name occurs more than once, the entire tag list is invalid."})
    _bad_version = dkim.get("dkim_bad_version") or []
    if _bad_version:
        items.append({"priority": "critical", "protocol": "DKIM",
                      "_kind": "dkim_version", "_selectors": _bad_version,
                      "action": f"Set v=DKIM1 on DKIM key {', '.join(_bad_version)}",
                      "plain_head": _one_or_many(
                          _bad_version,
                          "One of your email signing keys names a version receivers do not "
                          "accept, so they discard it and its signatures always fail.",
                          "of your email signing keys name a version receivers do not accept, "
                          "so they discard them and their signatures always fail."),
                      "who": WHO_EMAIL_PROVIDER,
                      "impact": "RFC 6376 section 3.6.1: a key record whose v= is anything but DKIM1 is discarded."})
    _unknown_type = dkim.get("dkim_unknown_key_type") or []
    if _unknown_type:
        items.append({"priority": "critical", "protocol": "DKIM",
                      "_kind": "dkim_type", "_selectors": _unknown_type,
                      "action": f"Set k=rsa or k=ed25519 on DKIM key {', '.join(_unknown_type)}",
                      "plain_head": _one_or_many(
                          _unknown_type,
                          "One of your email signing keys names a key type receivers do not "
                          "know, so they ignore it and its signatures always fail.",
                          "of your email signing keys name a key type receivers do not know, "
                          "so they ignore them and their signatures always fail."),
                      "who": WHO_EMAIL_PROVIDER,
                      "impact": "RFC 6376 section 3.6.1: unrecognized key types are ignored, so the selector has no usable key."})
    _no_email = dkim.get("dkim_excludes_email") or []
    if _no_email:
        items.append({"priority": "critical", "protocol": "DKIM",
                      "_kind": "dkim_email", "_selectors": _no_email,
                      "action": f"Allow email on DKIM key {', '.join(_no_email)}",
                      "plain_head": _one_or_many(
                          _no_email,
                          "One of your email signing keys is limited to services other than "
                          "email, so receivers ignore it and its signatures always fail.",
                          "of your email signing keys are limited to services other than "
                          "email, so receivers ignore them and their signatures always fail."),
                      "who": WHO_EMAIL_PROVIDER,
                      "impact": "RFC 6376 section 3.6.1: a receiver checking mail ignores a key whose s= lists neither email nor *."})
    _sha1_only = dkim.get("dkim_sha1_only") or []
    if _sha1_only:
        items.append({"priority": "critical", "protocol": "DKIM",
                      "_kind": "dkim_sha1", "_selectors": _sha1_only,
                      "action": f"Allow SHA-256 on DKIM key {', '.join(_sha1_only)}",
                      "plain_head": ("One of your email signing keys only accepts an old hash "
                                     "that receivers refuse, so its signatures always fail."
                                     if len(_sha1_only) == 1 else
                                     f"{_count_word(len(_sha1_only))} of your email signing keys "
                                     "only accept an old hash that receivers refuse, so their "
                                     "signatures always fail."),
                      "who": WHO_EMAIL_PROVIDER,
                      "impact": "h=sha1 limits the key to SHA-1, which RFC 8301 forbids receivers to accept."})
    _test_mode = dkim.get("dkim_test_mode") or []
    if _test_mode:
        items.append({"priority": "medium", "protocol": "DKIM",
                      "_kind": "dkim_test", "_selectors": _test_mode,
                      "action": f"Turn off DKIM test mode on {', '.join(_test_mode)}",
                      "plain_head": ("A signing key is still marked as a test, so receivers "
                                     "may ignore its signatures."),
                      "who": WHO_EMAIL_PROVIDER,
                      "impact": "t=y lets receivers treat mail signed with this key as unsigned (RFC 6376)."})
    _v_order = dkim.get("dkim_version_not_first") or []
    if _v_order:
        items.append({"priority": "medium", "protocol": "DKIM",
                      "_kind": "dkim_vorder", "_selectors": _v_order,
                      "action": f"Move v=DKIM1 to the front of DKIM key {', '.join(_v_order)}",
                      "plain_head": _one_or_many(
                          _v_order,
                          "One of your email signing keys does not start with v=DKIM1. Some "
                          "receivers will reject it, so its signatures can fail there.",
                          "of your email signing keys do not start with v=DKIM1. Some "
                          "receivers will reject them, so their signatures can fail there."),
                      "who": WHO_EMAIL_PROVIDER,
                      "impact": "RFC 6376 section 3.6.1 requires v= to be the first tag. Receivers differ on a record that breaks this."})

    # DKIM weak keys
    dkim_deep = dkim.get("dkim_deep", {})
    # A key that does not parse is broken now, not weak. has_weak stayed False
    # for it, so the roadmap said nothing at all about a key failing every
    # signature it makes.
    if dkim_deep and dkim_deep.get("has_invalid"):
        items.append({"priority": "critical", "protocol": "DKIM", "_kind": "dkim_invalid",
                      "_selectors": [k["selector"] for k in dkim_deep.get("keys", [])
                                     if k.get("invalid")],
                      "action": "Republish the unparseable DKIM key",
                      "plain_head": ("One of your email signing keys cannot be read, so mail "
                                     "signed with it fails the signature check."),
                      "who": WHO_EMAIL_PROVIDER,
                      "impact": "The published key does not parse, so every message signed with that selector fails DKIM."})
    # An RSA key under 1024 bits is rejected today (RFC 8301 section 3.2). It
    # had the weak-key row, whose head ends "It still works."
    _too_small = [k["selector"] for k in (dkim_deep or {}).get("keys", [])
                  if k.get("too_small")]
    if _too_small:
        items.append({"priority": "critical", "protocol": "DKIM", "_kind": "dkim_weak",
                      "_selectors": _too_small,
                      "action": ("Replace the DKIM key that is too small with a 2048-bit key"
                                 if len(_too_small) == 1 else
                                 f"Replace the {len(_too_small)} DKIM keys that are too small "
                                 "with 2048-bit keys"),
                      "plain_head": _one_or_many(
                          _too_small,
                          "One of your email signing keys is too short. Receivers reject "
                          "its signatures, so mail signed with it fails the signature check.",
                          "of your email signing keys are too short. Receivers reject "
                          "their signatures, so mail signed with them fails the signature check."),
                      "who": WHO_EMAIL_PROVIDER,
                      "impact": ("RFC 8301 section 3.2: receivers must not accept a signature "
                                 "made with an RSA key under 1024 bits.")})
    if dkim_deep and dkim_deep.get("has_weak"):
        # Count the keys the analysis rated weak, so one 1024-bit key is not
        # reported as "keys". A key whose size was not read is not counted.
        _weak_n = sum(1 for k in dkim_deep.get("keys", [])
                      if k.get("rating") in ("red", "amber") and (k.get("bits") or 0) > 0
                      and not k.get("revoked") and not k.get("too_small")) or 1
        items.append({"priority": "high", "protocol": "DKIM", "_kind": "dkim_weak",
                      "_selectors": [k["selector"] for k in dkim_deep.get("keys", [])
                                     if k.get("rating") in ("red", "amber")
                                     and (k.get("bits") or 0) > 0 and not k.get("revoked")
                                     and not k.get("too_small")],
                      "action": ("Rotate the weak DKIM key to 2048-bit" if _weak_n == 1
                                 else f"Rotate {_weak_n} weak DKIM keys to 2048-bit"),
                      "plain_head": ("One of your email signing keys is shorter than "
                                     "recommended. It still works." if _weak_n == 1 else
                                     f"{_count_word(_weak_n)} of your email signing keys are "
                                     "shorter than recommended. They still work."),
                      "who": WHO_EMAIL_PROVIDER,
                      "impact": ("This key is below current recommendations and should be rotated."
                                 if _weak_n == 1 else
                                 "These keys are below current recommendations and should be rotated.")})

    # SPF lookup count. The band is the same one the card, the deliverability
    # summary and the optimization list read, so this row cannot call a count
    # high priority that the card calls well within the limit.
    #
    # Over the limit is critical, the same tier as a duplicate SPF record: both
    # are a PermError. At high it sorted behind a weak DKIM
    # key added earlier in the same tier and lost the biggest-risk slot to it.
    spf_deep = spf.get("spf_deep") or {}
    _spf_band = _spf_card_band(spf)
    if _spf_band == "over":
        items.append({"priority": "critical", "protocol": "SPF", "_kind": "spf_lookups",
                      "action": ("Reduce SPF lookups ("
                                 + lookup_ratio_text(spf_deep['lookup_count'],
                                                     spf_deep.get('lookup_truncated'))
                                 + ")"),
                      "plain_head": ("Your approved sender list needs more DNS lookups than "
                                     "receiving servers allow, so some or all of your mail fails "
                                     "this check. A valid DKIM signature aligned with your From domain can still let DMARC pass."),
                      "who": WHO_DNS_HOST,
                      "impact": "Past 10 lookups, receivers return PermError. Some or all of your mail fails SPF, depending on the order of the record. For that mail, DMARC relies on DKIM alone."})
    elif _spf_band == "near":
        items.append({"priority": "medium", "protocol": "SPF", "_kind": "spf_lookups",
                      "action": f"Free up SPF lookups ({spf_deep['lookup_count']}/10)",
                      "plain_head": ("Your approved sender list is close to its limit. One "
                                     "more service could break it."),
                      "who": WHO_DNS_HOST,
                      "impact": "One more include, a, or mx mechanism would take this past 10. "
                                "Past 10, receivers return PermError. Some or all of your mail fails SPF, "
                                "depending on the order of the record. For that mail, DMARC relies on DKIM "
                                "alone."})

    # Nameservers. A red or amber card here had no row and no remediation
    # anywhere on the page. The action is the card's own fix text.
    ns_card = check_map.get("Nameservers", {})
    if ns_card.get("status") in ("fail", "warn"):
        items.append({"priority": "high" if ns_card["status"] == "fail" else "medium",
                      "protocol": "Nameservers",
                      "action": _roadmap_fix_text(ns_card) or "Fix the nameserver delegation",
                      # The fault head is for a red card. An amber card (all
                      # nameservers in one network block) works, so it gets the
                      # warn head, and a serial mismatch gets its own.
                      "plain_head": (_ns_serial_head(ns_card) if _ns_serial_only(ns_card)
                                     else _fallback_head("Nameservers", ns_card["status"])),
                      "who": WHO_DNS_HOST,
                      "impact": "Nameservers answer every DNS query for this domain, so a fault "
                                "here can stop mail and the website from resolving."})

    # ── Medium ──────────────────────────────────────────────
    # Every gate below reads a pill_label or a count, and an absent card returns
    # the default for both. A scoped audit that never ran MTA-STS, TLS-RPT, DANE
    # or BIMI therefore produced "configure this" advice about checks it did not
    # perform. A check whose lookup failed is excluded for the same reason.
    def _assessed(card):
        return bool(card) and card.get("status") != "unavailable"

    # MTA-STS, TLS-RPT and DANE protect inbound delivery to MX hosts. With no
    # MX there is none, and naming MTA-STS as the biggest risk told a domain
    # that receives no mail its encryption could be stripped.
    if has_mx and _assessed(mta_sts) and mta_sts.get("pill_label") == PILL_ABSENT:
        items.append({"priority": "medium", "protocol": "MTA-STS", "_kind": "mta_sts_absent",
                      "action": "Configure MTA-STS for TLS enforcement",
                      "plain_head": ("Optional: sending servers are not told to require "
                                     "encryption when they deliver to you."),
                      "who": WHO_MAIL_SERVER,
                      "impact": "Without MTA-STS, a sending server that cannot reach your mail server over TLS falls back to plaintext and nothing tells you."})

    if has_mx and _assessed(tls_rpt) and tls_rpt.get("pill_label") == PILL_ABSENT:
        items.append({"priority": "medium", "protocol": "TLS-RPT", "_kind": "tls_rpt_absent",
                      "action": "Configure TLS-RPT for failure visibility",
                      "plain_head": "Optional: you would not hear about failed encrypted deliveries to you.",
                      "who": WHO_DNS_HOST,
                      "impact": "You get no report when a sending server fails to reach your mail server over TLS."})
    elif has_mx and _assessed(tls_rpt) and tls_rpt.get("status") == "fail":
        # Published but broken: the row says what to fix, not "configure".
        items.append({"priority": "medium", "protocol": "TLS-RPT", "_kind": "tls_rpt_fail",
                      "action": _roadmap_fix_text(tls_rpt) or "Fix the TLS-RPT record",
                      "plain_head": ("Your encryption failure report record is broken, so "
                                     "no failure reports are sent."),
                      "who": WHO_DNS_HOST,
                      "impact": "While the record is broken, sending servers send no TLS failure reports."})

    if has_mx and _assessed(dane) and dane.get("pill_label") == PILL_ABSENT:
        items.append({"priority": "medium", "protocol": "DANE",
                      "action": "Consider DANE TLSA records",
                      "plain_head": ("Optional: sending servers cannot check your mail "
                                     "server's certificate against your DNS."),
                      "who": WHO_MAIL_SERVER,
                      "impact": "Without DANE, a sending server has no way to check your mail server's certificate against DNS; it trusts whichever certificate authority issued it."})

    # RFC 9989 readiness gaps. The reason strings are written for the health
    # panel, so they are restated here as something to do: a row that reads
    # "Address: Removed tags: pct, ri" is a label, not an instruction.
    # Each DMARC row carries the record that does what the row says. The
    # plan used to show the readiness panel's one suggested record on every
    # DMARC row, so "Bring the subdomain policy up" offered a record that
    # kept sp=none.
    _cur = dmarc.get("record") if _assessed(dmarc) else None
    # The removed-tags row comes from the record, not the health reasons: a
    # p=none record's verdict is "monitoring" and names no reasons, so its
    # pct got no row at all.
    _removed = [t for t in RFC9989_RETIRED_TAGS if t in _parse_record_tags(_cur or "")]
    if _removed:
        _reasons = [f"Removed tags: {', '.join(_removed)}"]
    else:
        _reasons = []
    if health.get("status") in ("compatible", "attention"):
        _reasons += [r for r in health.get("reasons", [])
                     if not r.lower().startswith("removed tags:")]
    if _reasons:
        for reason in _reasons:
            if reason.lower().startswith("removed tags:"):
                _tags = [t.strip() for t in reason.split(":", 1)[1].split(",") if t.strip()]
                _noun = "tag" if len(_tags) == 1 else "tags"
                _impact = "Receivers on RFC 9989 ignore them."
                if len(_tags) == 1:
                    _impact = "Receivers on RFC 9989 ignore it."
                if "pct" in _tags:
                    _impact = (_impact[:-1] + ", and pct never gave predictable control.")
                # Receivers on RFC 9989 ignore these tags, so removing them is
                # a tidy-up (low, never a "Do these first" item). pct below
                # 100 is the exception: RFC 7489 receivers still honor it, so
                # removing it changes how much failing mail the policy covers.
                _partial = _dmarc_pct_kept(_cur) if "pct" in _tags else None
                if _partial == 0:
                    # pct=0 applies the policy to none of the failing mail at
                    # RFC 7489 receivers: as weak as p=none there, so it ranks
                    # with the p=none row.
                    _priority = "high"
                    _head = ("Your policy covers none of the failing mail at "
                             "receivers that still read pct.")
                elif _partial is not None:
                    _priority = "medium"
                    _head = (f"Your policy covers only {_partial}% of failing mail at "
                             f"receivers that still read pct.")
                else:
                    _priority = "low"
                    _head = ("Tidy-up: your DMARC record has settings the new "
                             "standard dropped. Receivers ignore them.")
                items.append({"priority": _priority, "protocol": "DMARC",
                              "action": f"Remove the {_noun} RFC 9989 retired: {', '.join(_tags)}",
                              "plain_head": _head,
                              "who": WHO_DNS_HOST,
                              "impact": _impact,
                              "record": _edit_dmarc_record(_cur, remove=_tags),
                              "_dmarc_edit": {"remove": _tags}})
            elif reason in _ATTENTION_ROWS:
                action, impact = _ATTENTION_ROWS[reason]
                items.append({"priority": "medium", "protocol": "DMARC",
                              "action": action, "impact": impact,
                              "plain_head": ("Test mode is on, so receivers apply a weaker "
                                             "policy than the one you set."),
                              "who": WHO_DNS_HOST,
                              "record": _edit_dmarc_record(_cur, remove=["t"]),
                              "_dmarc_edit": {"remove": ["t"]}})
            # The weaker sp and np reasons get their rows below, from the
            # record, with the policy values in them.
    # p=quarantine with t=y: receivers on RFC 9989 take no action at all, and
    # no health reason names it, so the only rows were "move to p=reject" and
    # np, both keeping t=y (#358).
    if (_assessed(dmarc) and dmarc.get("record") and dmarc.get("status") != "fail"
            and not any(i.get("_dmarc_edit", {}).get("remove") == ["t"] for i in items)):
        _t_tags = _parse_record_tags(dmarc["record"])
        if (_t_tags.get("t", "").lower() == "y"
                and _t_tags.get("p", "").lower() == "quarantine"):
            items.append({"priority": "medium", "protocol": "DMARC",
                          "action": "Remove t=y so p=quarantine applies",
                          "impact": ("With t=y, RFC 9989 receivers take no action on mail "
                                     "that fails DMARC."),
                          "plain_head": ("Test mode is on, so receivers apply a weaker "
                                         "policy than the one you set."),
                          "who": WHO_DNS_HOST,
                          "record": _edit_dmarc_record(dmarc["record"], remove=["t"]),
                          "_dmarc_edit": {"remove": ["t"]}})

    # ── Low ─────────────────────────────────────────────────
    bimi = check_map.get("BIMI", {})
    if not _assessed(bimi):
        pass  # BIMI was not part of this run, so it gets no recommendation.
    elif bimi.get("records_found", 0) == 0:
        # No item. BIMI is optional branding, so "you have not adopted an
        # optional feature" is not a security recommendation, and it competed
        # for roadmap space with findings the domain can act on.
        pass
    elif bimi.get("declined"):
        # A declination record says the domain wants no logo shown. That is
        # a choice, not a BIMI setup to review.
        pass
    elif bimi.get("status") != "pass":
        action = _roadmap_fix_text(bimi) or "Review your BIMI configuration"
        items.append({"priority": "low", "protocol": "BIMI", "_kind": "bimi",
                      "action": action,
                      # A warn card is a record that works and is weak, so
                      # only a failing one says the logo may not show.
                      "plain_head": _fallback_head("BIMI", bimi.get("status")),
                      "who": WHO_DNS_HOST,
                      "impact": "An issue with your existing BIMI setup may prevent your logo from displaying."})

    # np= at an enforcing policy. Not a gap: an absent np inherits from p=,
    # so subdomains are already covered. Worth a low-priority note only
    # because an explicit np= is one less thing for a reader of the record
    # to infer, not because anything is unprotected without it.
    #
    # Unless sp= is published weaker than p=, in which case subdomains do not
    # inherit the enforcing policy and the note above is false about this
    # domain. That gap is the finding, and the np row is dropped for it: the
    # only DMARC row on ibm.com used to be "Consider adding an explicit np="
    # with "subdomains already inherit your enforcing policy" beside a card
    # saying sp=none contradicts p=reject.
    if _assessed(dmarc) and dmarc.get("record"):
        _dmarc_tags = _parse_record_tags(dmarc["record"])
        _p_val = _dmarc_tags.get("p", "").lower()
        _sp_val = _dmarc_tags.get("sp", "").lower()
        _pol_rank = {"none": 0, "quarantine": 1, "reject": 2}
        _sp_is_weaker = (_p_val in ("reject", "quarantine") and _sp_val in _pol_rank
                         and _pol_rank[_sp_val] < _pol_rank[_p_val])
        if _sp_is_weaker:
            if _sp_val == "none":
                _sp_impact = (
                    "With sp=none, mail from any subdomain that fails "
                    "authentication gets no DMARC action."
                )
            else:
                _sp_impact = (
                    f"sp={_sp_val} gives subdomains a weaker policy than the "
                    f"organizational domain; mail that fails authentication from "
                    f"any subdomain is {_sp_val}d rather than {_p_val}ed."
                )
            # A subdomain that inherits sp=quarantine from a p=reject parent
            # is at quarantine, which passes: the same policy published at an
            # apex gets a low "progress to reject" row, so this row is low
            # there too. It was high under a green card ("1 IMPORTANT" above
            # a tally of no cards to fix). At the record's own domain the
            # card warns (sp weaker than p) and the row stays high.
            items.append({"priority": "low" if dmarc.get("status") == "pass" else "high",
                          "protocol": "DMARC",
                          "action": f"Raise the subdomain policy to sp={_p_val}",
                          "plain_head": "Your subdomains get a weaker policy than your main domain.",
                          "who": WHO_DNS_HOST,
                          "impact": _sp_impact,
                          "record": _edit_dmarc_record(dmarc["record"], {"sp": _p_val}),
                          "_dmarc_edit": {"set": {"sp": _p_val}}})
        _np_val = _dmarc_tags.get("np", "").lower()
        if (_p_val in ("reject", "quarantine") and _np_val in _pol_rank
                and _pol_rank[_np_val] < _pol_rank[_p_val]):
            items.append({"priority": "high", "protocol": "DMARC",
                          "action": f"Set np={_p_val} to match the domain's policy",
                          "plain_head": "Made-up subdomains get a weaker policy than your main domain.",
                          "who": WHO_DNS_HOST,
                          "record": _edit_dmarc_record(dmarc["record"], {"np": _p_val}),
                          "_dmarc_edit": {"set": {"np": _p_val}},
                          "impact": (
                              f"np={_np_val} gives subdomains that do not exist, the kind "
                              f"invented for phishing, a weaker policy than p={_p_val}.")})
        if not _sp_is_weaker and _p_val in ("reject", "quarantine") and "np" not in _dmarc_tags:
            # np falls back to sp before p (RFC 9989 section 4.7), so the
            # explicit value is the one it inherits today. p alone offered
            # np=quarantine to github.com, whose sp=reject covers them now.
            _np_inherited = _sp_val if _sp_val in _pol_rank else _p_val
            items.append({"priority": "low", "protocol": "DMARC",
                          "action": "Consider adding an explicit np= tag",
                          "plain_head": "Optional: subdomains already get your policy.",
                          "who": WHO_DNS_HOST,
                          "record": _edit_dmarc_record(dmarc["record"], {"np": _np_inherited}),
                          "_dmarc_edit": {"set": {"np": _np_inherited}},
                          "impact": "Purely optional. Subdomains already inherit your enforcing policy without it."})

    # Items were appended in check order, which put a HIGH DMARC item above
    # a CRITICAL DKIM one while the tier counts above the table said
    # otherwise. Stable sort by rank so the web roadmap and the PDF agree
    # with their own counts; ties keep check order.
    # Every card that fails or warns gets a row, so no finding is left on the
    # page with nowhere to act on it. The rules above word the common cases;
    # the rest take the card's own fix text, with no invented impact.
    covered = {i["protocol"] for i in items}
    for card in checks:
        name = card.get("name", "")
        if name in covered or card.get("status") not in ("fail", "warn"):
            continue
        # The impact is why the row matters. A card verdict states what was
        # found ("SPF record configured"), so using it here printed the
        # current state where the reason belongs, and then carried it into
        # the biggest-risk slot. The card's fix text is the only other
        # sentence these rows have, and it is already the action, so these
        # rows carry no impact: the action shows on its own.
        fix = _roadmap_fix_text(card)
        if fix:
            # An enforce MTA-STS policy that misses an MX host refuses mail
            # to that host now: not a "could be stronger" row.
            _sts_gap = (name == "MTA-STS" and card.get("policy_mode") == "enforce"
                        and card.get("mx_uncovered"))
            items.append({"priority": ("high" if card["status"] == "fail"
                                       else "medium" if _sts_gap else "low"),
                          "_kind": "card_fix",
                          "protocol": name, "action": fix, "impact": "",
                          "plain_head": (card.get("plan_head")
                                         or _fallback_head(name, card["status"])),
                          "who": _ROW_WHO.get(name, WHO_DNS_HOST)})
            continue
        # No fix text. "Review the X findings" with nothing under "Why it
        # matters" is a row that asks the reader to go and work it out, and
        # the card it points at has plenty to say. Take the card's own
        # words: its first bad detail as the action, a second one as the
        # reason the row is here. A card with neither a fix nor a bad
        # detail has nothing for the reader to do, so it gets no row at all
        # rather than a row that says nothing.
        bad = [_without_article_link(d.get("text", "")) for d in card.get("details", [])
               if d.get("type") in ("error", "warning") and d.get("text")]
        if not bad:
            continue
        # The verdict states what was found ("SPF record configured"), not
        # why it matters, so it is not the impact. A second finding is.
        items.append({"priority": "high" if card["status"] == "fail" else "low",
                      "_kind": "card_fix",
                      "protocol": name, "action": bad[0],
                      "impact": bad[1] if len(bad) > 1 else "",
                      "plain_head": _fallback_head(name, card["status"]),
                      "who": _ROW_WHO.get(name, WHO_DNS_HOST)})

    # An inherited subdomain has no DMARC record of its own. Every row above
    # was worded from the organizational domain's record, and the plan offered
    # it for publishing at the subdomain's name, where it would replace the
    # policy the subdomain inherits (a record at the name is used and the
    # parent is never consulted, RFC 7489 section 6.6.3). Those changes are
    # made at the parent, so the rows say so and name its host. When the
    # subdomain already gets reject, nothing it could change there protects it
    # further, and one line saying where the policy lives is enough.
    _inh_from = dmarc.get("inherited_from")
    if _inh_from:
        _parent_host = f"_dmarc.{_inh_from}"
        # The row about duplicate records at this name stays as it is: that
        # change is made here, not at the parent (#354).
        _own_rows = [i for i in items if i.get("_kind") == "dmarc_multi"]
        _dmarc_rows = [i for i in items if i["protocol"] == "DMARC" and i not in _own_rows]
        # A gap in the parent's record that grades this card amber keeps
        # its row even under reject: missing reporting (#455), reports an
        # outside destination has not authorized (#454).
        _fault_rows = [i for i in _dmarc_rows
                       if i["action"] == "Add aggregate reporting (rua=)"
                       or i.get("_kind") == "dmarc_unauth"]
        if _dmarc_rows and dmarc.get("effective_policy") == "reject":
            items = [i for i in items if i["protocol"] != "DMARC" or i in _own_rows
                     or i in _fault_rows]
            _dmarc_rows = [i for i in _fault_rows if i.get("_kind") != "dmarc_unauth"]
            items.append({"priority": "low", "protocol": "DMARC",
                          "action": f"The policy is inherited from {_inh_from}, and changes are made there",
                          "plain_head": (f"Your policy comes from {_inh_from}, and it already asks "
                                         "receivers to refuse forged mail."),
                          "who": WHO_DNS_HOST,
                          "impact": "",
                          "what_note": f"This name already gets reject from the record at {_parent_host}."})
        # Rows about the parent's record are published at the parent.
        for i in [r for r in _dmarc_rows if r.get("_kind") != "dmarc_unauth"]:
            i["host"] = _parent_host
            _inh_note = (f"This record is at {_inh_from}, the organizational domain, "
                         f"so the change is made there. It applies to every subdomain "
                         f"that inherits it.")
            # A row's own note (the rua row's address) is kept after it.
            i["host_note"] = (f"{_inh_note} {i['host_note']}" if i.get("host_note")
                              else _inh_note)
            if not i.get("record"):
                i["what_note"] = i["host_note"]

    # An rua that names no mailbox is not carried into any proposed record:
    # "rua=mailto:" is invalid under the RFC 9989 ABNF and receives nothing.
    # Each record gets the same placeholder the reporting row uses (#456).
    _rua_home = _inh_from or domain
    for i in items:
        if i["protocol"] != "DMARC" or not i.get("record"):
            continue
        _rec_rua = _parse_record_tags(i["record"]).get("rua")
        if _rec_rua is not None and not _rua_has_mailbox(_rec_rua) and _rua_home:
            _ph = f"mailto:{plan_records.RUA_PLACEHOLDER}@{_rua_home}"
            i["record"] = _edit_dmarc_record(i["record"], {"rua": _ph}) or i["record"]
            if i.get("_dmarc_edit") is not None:
                i["_dmarc_edit"] = {**i["_dmarc_edit"],
                                    "set": {**(i["_dmarc_edit"].get("set") or {}), "rua": _ph}}
            _ph_note = (f"Replace {plan_records.RUA_PLACEHOLDER} with the mailbox or report "
                        "service that should receive the reports.")
            if _ph_note not in (i.get("host_note") or ""):
                i["host_note"] = f"{i['host_note']} {_ph_note}" if i.get("host_note") else _ph_note

    # A record that keeps pct below 100 says so beside it, under the record
    # where the host note goes on the web and in the PDF.
    for i in items:
        _note = _pct_kept_note(i.get("record")) if i["protocol"] == "DMARC" else None
        if _note:
            i["host_note"] = f"{i['host_note']} {_note}" if i.get("host_note") else _note

    if _dmarc_broken_row is not None:
        # Rows about the policy inside a record receivers may discard would
        # each republish the fault, or polish a policy that does not apply.
        items[:] = [i for i in items
                    if i.get("protocol") != "DMARC" or i is _dmarc_broken_row]
    _attach_plan_records(items, check_map, domain, now, staged)

    _rank: Dict[Any, int] = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    # Each row carries its card's status so the Priorities list can show it.
    # A row on a passing card is a recommendation, not a result, so it gets
    # the info icon: a green check there read as already done.
    # Within a tier, rows about something wrong come before rows about
    # something not yet adopted.
    for item in items:
        _card = check_map.get(item["protocol"], {})
        _card_status = _card.get("status")
        item["status"] = _card_status if _card_status in ("fail", "warn", "absent") else "info"
        # A check whose fix is not a DNS record says so in its own words,
        # and the row prints that under "What to change".
        if _card.get("plan_note"):
            item["what_note"] = _card["plan_note"]
    # An SOA serial mismatch between nameservers of one provider is amber and
    # usually a zone change still propagating. Its Nameservers row is added
    # ahead of the DMARC rows, so on a tie it took the biggest-risk slot
    # (google.com). Within a tier it sorts after every other row.
    def _transient_ns(item):
        if item["protocol"] != "Nameservers" or item["status"] != "warn":
            return False
        return _ns_serial_only(check_map["Nameservers"])
    # Doc 92: within a tier, rows about something broken come first, then
    # something weak, then a recommendation on a passing card, then an
    # optional protocol not set up.
    # On a further tie, the protocol nearest to spoofing protection leads:
    # london.gov.uk (p=quarantine; pct=0) listed a 1024-bit DKIM key, which
    # still works, ahead of a policy that applies to none of the failing mail.
    _status_rank: Dict[Any, int] = {"fail": 0, "warn": 1, "info": 2, "absent": 3}
    _protocol_rank: Dict[Any, int] = {"DMARC": 0, "SPF": 1, "DKIM": 2}
    items.sort(key=lambda i: (_rank.get(i.get("priority"), 4), _transient_ns(i),
                              _status_rank.get(i["status"], 2),
                              _protocol_rank.get(i.get("protocol"), 3)))

    for item in items:
        # Every row has both fields, whichever rule above built it.
        if not item.get("plain_head"):
            item["plain_head"] = _fallback_head(item["protocol"], item["status"])
        if item.get("who") not in ROADMAP_WHO:
            item["who"] = _ROW_WHO.get(item["protocol"], WHO_DNS_HOST)
        # An optional protocol that is not set up. The plan groups these
        # under "Optional extras", and they never reach do_first.
        item["optional"] = item["status"] == "absent"
        # A serial mismatch that may still be propagating stays in the plan
        # and is never one of the first things to do.
        item["self_clearing"] = (item["protocol"] == "Nameservers"
                                 and _ns_serial_transient(check_map.get("Nameservers")))

    # Every record the plan asks for, in plan order, with edits to one
    # record folded together. The markers the rules above left are dropped.
    change_set = plan_records.build_change_set(
        items, {"dmarc": _edit_dmarc_record, "tags": plan_records.edit_tag_list},
        domain=domain)
    for item in items:
        for k in [k for k in item if k.startswith("_")]:
            del item[k]

    # Count by tier
    tiers = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for item in items:
        tiers[item["priority"]] = tiers.get(item["priority"], 0) + 1

    # A roadmap with no items is only an all-clear when every protocol was
    # actually examined. Two things produce an empty list that is not good news:
    # a check whose lookup never completed carries status "unavailable" and
    # passes through every gate above untouched, and a scoped audit never
    # produces the card at all. Saying "meets all current best practices across
    # all protocols" on either is a claim about protocols this run did not read.
    #
    # A third case sits between them: DKIM probing completes and still cannot
    # settle the question, because selectors are not enumerable from DNS. That
    # is not a lookup that failed, so it does not belong in `unread`, and
    # saying "the DKIM lookup did not complete" about it would be untrue.
    _ROADMAP_PROTOCOLS = ("DMARC", "SPF", "DKIM", "MTA-STS", "TLS-RPT", "DANE", "BIMI")
    unread = [n for n in _ROADMAP_PROTOCOLS
              if check_map.get(n, {}).get("status") == "unavailable"
              and check_map.get(n, {}).get("unavailable_kind") != "not_enumerable"]
    unconfirmed = [n for n in _ROADMAP_PROTOCOLS
                   if check_map.get(n, {}).get("unavailable_kind") == "not_enumerable"]
    not_run = [n for n in _ROADMAP_PROTOCOLS if n not in check_map]

    _unconfirmed_note = (
        # The DKIM search stopped early (out of time, or its lookups went
        # unanswered or failed): the reason is the search, not enumeration.
        " The DKIM selector search did not finish, so nothing here says whether "
        "DKIM is configured."
    ) if unconfirmed and check_map.get("DKIM", {}).get("discovery") == "incomplete" else (
        f" {_join_names(unconfirmed)} could not be confirmed by probing, since a "
        "selector cannot be enumerated from DNS, so nothing here says whether it "
        "is configured."
    ) if unconfirmed else ""

    total = len(items)
    if total == 0 and unread:
        summary = (
            f"No action items, but the {_join_names(unread)} "
            f"{'lookups' if len(unread) > 1 else 'lookup'} did not complete, so "
            f"{'those protocols were' if len(unread) > 1 else 'that protocol was'} "
            "not assessed. This is not an all-clear."
        ) + _unconfirmed_note
    elif total == 0 and not_run:
        summary = (
            "No action items across the protocols this audit covered. "
            f"{_join_names(not_run)} "
            f"{'were' if len(not_run) > 1 else 'was'} outside the scope of this "
            "run and not checked."
        ) + _unconfirmed_note
    elif total == 0 and unconfirmed:
        summary = (
            "No action items across the protocols this audit could assess."
            + _unconfirmed_note
            + " This is not an all-clear."
        )
    elif total == 0:
        summary = "No action items across the protocols checked."
    else:
        summary = f"{total} recommendation{'s' if total != 1 else ''} across {sum(1 for v in tiers.values() if v > 0)} priority tier{'s' if sum(1 for v in tiers.values() if v > 0) != 1 else ''}." + _unconfirmed_note

    return {
        "items": items,
        "tiers": tiers,
        "summary": summary,
        "change_set": change_set,
        "staged_path": staged,
    }


# ============================================================
# TTL Freshness Helpers (Prompt 18, Part 2)
# ============================================================


def format_ttl(ttl: Optional[int]) -> Optional[Dict]:
    """Convert a TTL value into a human-readable freshness indicator."""
    if ttl is None:
        return None

    if ttl < 300:
        category = "very_short"
        label = "Very short TTL"
        detail = "Resolvers pick up a change to this record within 5 minutes."
    elif ttl <= 3600:
        minutes = -(-ttl // 60)
        category = "short"
        label = "Short TTL"
        detail = f"Changes propagate within {minutes} minute{'s' if minutes != 1 else ''}."
    elif ttl <= 86400:
        hours = -(-ttl // 3600)
        category = "standard"
        label = "Standard TTL"
        detail = f"Changes propagate within {hours} hour{'s' if hours != 1 else ''}."
    else:
        hours = ttl // 3600
        days = ttl // 86400
        category = "long"
        label = "Long TTL"
        if days >= 1:
            detail = f"Changes take over {days} day{'s' if days != 1 else ''} to propagate."
        else:
            detail = f"Changes take over {hours} hours to propagate."

    return {
        "ttl": ttl,
        "category": category,
        "label": label,
        "detail": detail,
        "human": _humanize_seconds(ttl),
    }


def _humanize_seconds(seconds: int) -> str:
    """Convert seconds to a human-readable duration, rounded up. The text
    around it tells the reader to wait that long, so it must not undershoot."""
    if seconds < 60:
        return f"{seconds}s"
    if seconds < 86400:
        total_m = -(-seconds // 60)
        h, m = divmod(total_m, 60)
        if not h:
            return f"{m}m"
        return f"{h}h{m}m" if m else f"{h}h"
    total_h = -(-seconds // 3600)
    d, h = divmod(total_h, 24)
    return f"{d}d{h}h" if h else f"{d}d"


# ============================================================
# Change Detection (Prompt 18, Part 1)
# ============================================================


_RECORD_TYPE_LABELS = {
    "dmarc": "DMARC",
    "spf": "SPF",
    "mx": "MX Records",
    "mta-sts": "MTA-STS",
    "tls-rpt": "TLS-RPT",
    "dnssec": "DNSSEC",
    "caa": "CAA",
    "nameservers": "Nameservers",
}


# Shown in place of the value on the side of a change where nothing is published.
_NO_RECORD_PUBLISHED = "(no record published)"


def _classify_change(record_type: str, old_value: str, new_value: str) -> Dict:
    """Analyze what specifically changed between two record values and whether
    the change is an improvement or regression."""
    change: Dict[str, Any] = {
        "description": f"{_RECORD_TYPE_LABELS.get(record_type, record_type)} record changed",
        "is_improvement": None,  # True = green, False = red, None = neutral
    }

    if record_type == "dmarc":
        old_tags = _parse_record_tags(old_value)
        new_tags = _parse_record_tags(new_value)

        # Check policy change
        old_p = old_tags.get("p", "")
        new_p = new_tags.get("p", "")
        policy_rank = {"none": 0, "quarantine": 1, "reject": 2}
        if old_p != new_p:
            old_rank = policy_rank.get(old_p.lower(), -1)
            new_rank = policy_rank.get(new_p.lower(), -1)
            if new_rank > old_rank:
                change["description"] = f"Policy upgraded from p={old_p} to p={new_p}"
                change["is_improvement"] = True
            elif new_rank < old_rank:
                change["description"] = f"Policy downgraded from p={old_p} to p={new_p}"
                change["is_improvement"] = False
            else:
                change["description"] = f"Policy changed from p={old_p} to p={new_p}"

        # A policy-rank verdict (upgrade/downgrade) is the dominant signal
        # for DMARC posture. Once set, the checks below must not overwrite
        # it -- e.g. adding rua= alongside a p=reject -> p=none downgrade
        # is still a regression, not an improvement.
        policy_decided = change["is_improvement"] is not None

        # Check sp change
        old_sp = old_tags.get("sp", "")
        new_sp = new_tags.get("sp", "")
        if not policy_decided and old_sp != new_sp and old_p == new_p:
            change["description"] = f"Subdomain policy changed from sp={old_sp or '(absent)'} to sp={new_sp or '(absent)'}"
            sp_old_rank = policy_rank.get(old_sp.lower(), -1) if old_sp else -1
            sp_new_rank = policy_rank.get(new_sp.lower(), -1) if new_sp else -1
            change["is_improvement"] = sp_new_rank > sp_old_rank

        # Check np added
        if not policy_decided and "np" not in old_tags and "np" in new_tags:
            change["description"] = f"Added np={new_tags['np']} (RFC 9989 tag)"
            change["is_improvement"] = True

        # Check rua added/removed
        if not policy_decided:
            if "rua" not in old_tags and "rua" in new_tags:
                change["description"] = "Added aggregate reporting (rua=)"
                change["is_improvement"] = True
            elif "rua" in old_tags and "rua" not in new_tags:
                change["description"] = "Removed aggregate reporting (rua=)"
                change["is_improvement"] = False

    elif record_type == "spf":
        # Check for all-mechanism changes
        old_all = _extract_spf_all(old_value)
        new_all = _extract_spf_all(new_value)
        # ~all and -all rank the same: DMARC is the policy layer, so moving
        # between them is neither a hardening nor a weakening.
        all_rank = {"+all": 0, "?all": 1, "~all": 2, "-all": 2}
        if old_all != new_all:
            old_rank = all_rank.get(old_all, -1)
            new_rank = all_rank.get(new_all, -1)
            if new_rank > old_rank:
                change["description"] = f"SPF hardened: {old_all} to {new_all}"
                change["is_improvement"] = True
            elif new_rank < old_rank:
                change["description"] = f"SPF weakened: {old_all} to {new_all}"
                change["is_improvement"] = False
            else:
                change["description"] = f"SPF all mechanism changed: {old_all} to {new_all}"

    return change


# At exactly 10 nothing fails yet. ip4 and ip6 cost no lookup, so only a
# mechanism that does is named.
SPF_AT_LIMIT = ("Your SPF record is at the 10 lookup limit. One more include, a, mx, or exists will push it over, and receiving servers will return an error instead of a pass.")

# RFC 8301 section 3.2: verifiers MUST NOT treat signatures from RSA keys
# under 1024 bits as valid.
SUB1024_KEY = ("Under 1024 bits. Receiving servers must reject signatures from keys "
               "this small (RFC 8301), so this key fails now. Replace it with a "
               "2048-bit key.")


def _parse_record_tags(record: str) -> Dict[str, str]:
    """Parse tag=value pairs from a DMARC-style record."""
    tags = {}
    for part in record.split(";"):
        part = part.strip()
        if "=" in part:
            k, _, v = part.partition("=")
            # First occurrence wins on a duplicated tag, as in the engine.
            # Last-wins here made the plan and the attack surface read
            # p=none from "p=reject; p=none" while the card read reject (#362).
            tags.setdefault(k.strip().lower(), v.strip())
    return tags


def _extract_spf_all(record: str) -> str:
    """Extract the all mechanism from an SPF record."""
    parts = record.strip().split()
    for p in reversed(parts):
        p_lower = p.lower()
        if p_lower in ("+all", "-all", "~all", "?all", "all"):
            return p_lower
    return ""


def _normalize_record_for_comparison(value: str) -> str:
    """Normalize a DNS record string so whitespace-only differences are ignored.

    Strips extra spaces, standardizes semicolon/space patterns (e.g. both
    ``p=quarantine;sp=reject`` and ``p=quarantine; sp=reject`` become the same
    canonical form). Letter case is kept: a DKIM key and the local part of a
    reporting address are case sensitive. Hostname record types are compared
    without case by the caller.
    """
    import re
    if not value:
        return ""
    # Collapse all runs of whitespace to a single space
    s = re.sub(r'\s+', ' ', value.strip())
    # Standardize semicolons: ensure exactly "; " (semicolon + one space)
    s = re.sub(r'\s*;\s*', '; ', s)
    return s


def build_change_detection(
    raw_results: Dict,
    history: Dict[str, list],
) -> Optional[Dict]:
    """Build the change detection section from snapshot history.

    Args:
        raw_results: Current raw audit results keyed by check name
        history: Dict of record_type -> list of historical snapshots (newest first)
    """
    if not history:
        return {"status": "first_audit", "changes": []}

    changes = []

    def _comparable(record_type, value):
        value = _normalize_record_for_comparison(value)
        # These types hold hostnames, which compare without regard to case.
        # Rows stored before hostnames were lowercased are still in the table.
        if record_type in ("mx", "nameservers") or record_type.startswith("dane:"):
            value = value.lower()
        return value

    def _changed_pairs(snapshots, record_type=""):
        """Consecutive (older, newer) snapshots that differ beyond whitespace
        (e.g. semicolon spacing from record normalization across runs)."""
        for i in range(len(snapshots) - 1):
            newer, older = snapshots[i], snapshots[i + 1]
            if _comparable(record_type, newer["record_value"]) == \
                    _comparable(record_type, older["record_value"]):
                continue
            if newer["record_hash"] != older["record_hash"]:
                yield older, newer

    for record_type in _RECORD_TYPE_LABELS:
        for older, newer in _changed_pairs(history.get(record_type, []), record_type):
            label = _RECORD_TYPE_LABELS[record_type]
            old_value, new_value = older["record_value"], newer["record_value"]
            if not new_value:
                # An empty snapshot is a removal: the type was published and
                # a completed lookup no longer finds it.
                classification = {"description": f"{label} record removed", "is_improvement": False}
                new_value = _NO_RECORD_PUBLISHED
            elif not old_value:
                classification = {"description": f"{label} record published again", "is_improvement": True}
                old_value = _NO_RECORD_PUBLISHED
            else:
                classification = _classify_change(record_type, old_value, new_value)
            changes.append({
                "record_type": record_type,
                "record_label": label,
                # The card the page shows this change on, by its exact name.
                "card": label,
                "timestamp": newer["timestamp"],
                "old_value": old_value,
                "new_value": new_value,
                "description": classification["description"],
                "is_improvement": classification["is_improvement"],
            })

    # DKIM selectors and DANE hosts are stored one record type each.
    for rt, snapshots in history.items():
        if rt.startswith("dkim:"):
            selector = rt.split(":", 1)[1]
            label = f"DKIM ({selector})"
            description = f"DKIM key for selector '{selector}' changed (possible rotation)"
            is_improvement = True
        elif rt.startswith("dane:"):
            host = rt.split(":", 1)[1]
            label = f"DANE ({host})"
            description = f"TLSA records for {host} changed"
            is_improvement = None
        else:
            continue
        for older, newer in _changed_pairs(snapshots, rt):
            changes.append({
                "record_type": rt,
                "record_label": label,
                "card": "DKIM" if rt.startswith("dkim:") else "DANE",
                "timestamp": newer["timestamp"],
                "old_value": older["record_value"],
                "new_value": newer["record_value"],
                "description": description,
                "is_improvement": is_improvement,
            })

    # Sort changes by timestamp (newest first)
    changes.sort(key=lambda c: c.get("timestamp", ""), reverse=True)

    return {
        "status": "changes_found" if changes else "no_changes",
        "changes": changes,
    }


# ============================================================
# Consistency Findings (Prompt 18, Part 4)
# ============================================================


def build_consistency_findings(
    raw_results: Dict,
    checks: List[Dict],
) -> Optional[List[Dict]]:
    """Check for cross-record inconsistencies that suggest partial updates
    or configuration drift.

    Returns a list of finding dicts, or None if no findings.
    """
    findings = []
    check_map = {c.get("name", ""): c for c in checks}

    # 1. SPF includes that resolve to empty/error
    spf_deep = check_map.get("SPF", {}).get("spf_deep")
    if spf_deep:
        for mech in spf_deep.get("mechanisms", []):
            if mech.get("type") == "include" and mech.get("provider") is None:
                # Could be decommissioned service, but only flag if we also don't know the provider
                pass  # Covered by SPF deep analysis already

    # 2. MTA-STS MX mismatch
    mta_sts_raw = raw_results.get("mta_sts", {})
    mx_raw = raw_results.get("mx", {})
    mta_sts_mx = mta_sts_raw.get("policy_mx") or []
    actual_mx = []
    for detail in mx_raw.get("mx_details", []):
        host = detail.get("hostname", "").rstrip(".")
        if host:
            actual_mx.append(host.lower())
    if mta_sts_mx and actual_mx:
        mta_set = {m.lower().lstrip("*.") for m in mta_sts_mx}
        mx_set = set(actual_mx)
        # Check if any actual MX is not covered by MTA-STS
        uncovered = []
        for mx_host in mx_set:
            covered = False
            for pattern in mta_set:
                if mx_host == pattern or mx_host.endswith("." + pattern):
                    covered = True
                    break
            if not covered:
                uncovered.append(mx_host)
        if uncovered:
            findings.append({
                "protocol": "MTA-STS",
                "badge": "Configuration Drift",
                "title": "MTA-STS policy does not cover all MX hosts",
                "detail": (
                    f"Your MTA-STS policy does not list {', '.join(uncovered)}. "
                    f"Senders enforcing MTA-STS may refuse to deliver to "
                    f"{'this host' if len(uncovered) == 1 else 'these hosts'}."
                ),
                "severity": "warning",
            })

    # 3. DKIM selectors that resolve to NXDOMAIN
    dkim_raw = raw_results.get("dkim", {})
    for sel in dkim_raw.get("found_selectors", []):
        if sel.get("status") == "nxdomain" or (not sel.get("record") and sel.get("selector")):
            pass  # Already handled by DKIM check

    # 4. Removed: an external rua destination was flagged for not appearing in
    # the SPF record. SPF does not authorize DMARC report destinations, the
    # <domain>._report._dmarc.<destination> record does, and the anomaly
    # detector already checks that one against parsed report_destinations.

    # 5. CAA vs MTA-STS certificate providers
    caa_raw = raw_results.get("caa", {})
    caa_cas = [ca.lower() for ca in caa_raw.get("authorized_cas", [])]
    if caa_cas and mta_sts_raw.get("policy_mode") == "enforce":
        _sts_domain = mta_sts_raw.get("domain")
        _sts_host = f"mta-sts.{_sts_domain}" if _sts_domain else "the mta-sts host"
        findings.append({
            "protocol": "CAA",
            "badge": "Informational",
            "title": "CAA records may affect MTA-STS certificate renewal",
            "detail": (
                f"Your CAA records restrict certificate issuance to: {', '.join(caa_raw.get('authorized_cas', []))}. "
                f"The certificate for {_sts_host} must come from one of these CAs. "
                f"If it cannot renew, senders cannot fetch your policy."
            ),
            "severity": "info",
        })

    return findings if findings else None


# ============================================================
# Subdomain Discovery & Audit (Prompt 17)
# ============================================================


def build_subdomain_audit(
    raw: Dict,
    policy: Optional[str] = None,
    sp: Optional[str] = None,
    np: Optional[str] = None,
    has_record: bool = False,
) -> Optional[Dict]:
    """Transform raw subdomain probe results into a structured audit section.

    Classifies each discovered subdomain as active mail sender, exists but no
    mail config, or does not exist, and determines the effective DMARC policy.

    Args:
        raw: Output from _audit_subdomains() with "probes" list
        policy: Root domain DMARC p= value (e.g. "reject", "none")
        sp: Root domain sp= value (or None if absent)
        np: Root domain np= value (or None if absent)
        has_record: Whether root domain has a DMARC record at all
    """
    probes = raw.get("probes", [])
    if not probes:
        return None

    # Effective subdomain policy: sp= if set, otherwise falls back to p=
    effective_sp = sp if sp else policy
    # Effective non-existent subdomain policy: np= if set, otherwise sp= then p=
    effective_np = np if np else (sp if sp else policy)

    subdomains = []
    for probe in probes:
        sub = probe.get("subdomain", "")
        exists = probe.get("exists", False)
        has_mx = probe.get("has_mx", False)
        has_spf = probe.get("has_spf", False)
        has_dmarc = probe.get("has_dmarc", False)
        dmarc_record = probe.get("dmarc_record")

        sends_mail = has_mx or has_spf
        mail_reason = []
        if has_mx:
            mail_reason.append("MX")
        if has_spf:
            mail_reason.append("SPF")

        # Determine effective policy
        if has_dmarc and dmarc_record:
            # Parse the subdomain's own DMARC record for its policy
            own_policy = None
            for part in dmarc_record.split(";"):
                part = part.strip()
                if part.startswith("p="):
                    own_policy = part[2:].strip().lower()
                    break
            eff_policy = own_policy or "none"
            policy_display = f"p={eff_policy}"
        elif exists:
            eff_policy = effective_sp or "none"
            if sp:
                policy_display = f"Inherits sp={sp}"
            elif policy:
                policy_display = f"Inherits p={policy}"
            else:
                policy_display = "No DMARC (none)"
        else:
            eff_policy = effective_np or "none"
            if np:
                policy_display = f"np={np}"
            elif sp:
                policy_display = f"No np=, fallback sp={sp}"
            elif policy:
                policy_display = f"No np=, fallback p={policy}"
            else:
                policy_display = "No np=, fallback none"

        # Status: protected / partial / exposed
        if eff_policy == "reject":
            status = "protected"
            status_label = "Protected"
            color = "green"
        elif eff_policy == "quarantine":
            status = "partial"
            status_label = "Quarantine"
            color = "amber"
        else:
            status = "exposed"
            status_label = "Exposed"
            color = "red"

        # If no DMARC record on root at all, everything is exposed
        if not has_record and not has_dmarc:
            status = "exposed"
            status_label = "Exposed"
            color = "red"
            policy_display = "No DMARC record"

        # A probed name that does not exist is not a subdomain this domain
        # has, so it is not "Exposed". intelligentsia.com (p=none, no np=)
        # showed twenty red "Exposed" rows under a header that said "20
        # subdomains probed, none exposed". The policy column still says what
        # a receiver would apply to mail using the name.
        if not exists:
            status = "absent"
            status_label = "Does not exist"
            color = "neutral"

        subdomains.append({
            "subdomain": sub,
            "exists": exists,
            "sends_mail": sends_mail,
            "mail_signals": ", ".join(mail_reason) if mail_reason else None,
            "has_own_dmarc": has_dmarc,
            "policy_display": policy_display,
            "status": status,
            "status_label": status_label,
            "color": color,
        })

    # Sort: exposed first, then partial, then protected, then names that do
    # not exist
    sort_order = {"exposed": 0, "partial": 1, "protected": 2, "absent": 3}
    subdomains.sort(key=lambda s: (sort_order.get(s["status"], 3), s["subdomain"]))

    # Summary stats
    total_discovered = sum(1 for s in subdomains if s["exists"])
    total_mail = sum(1 for s in subdomains if s["sends_mail"])
    exposed_mail = sum(1 for s in subdomains if s["status"] == "exposed" and s["sends_mail"])
    exposed_exist = sum(1 for s in subdomains if s["status"] == "exposed" and s["exists"] and not s["sends_mail"])

    # Build summary lines
    summary_lines = [
        f"{total_discovered} subdomain{'s' if total_discovered != 1 else ''} discovered, "
        f"{total_mail} with mail configuration",
    ]
    # Names that exist, not every probed name: the probe list is a fixed set
    # of guesses and most of them come back Exists: No.
    exposed_existing = [s["subdomain"] for s in subdomains
                        if s["status"] == "exposed" and s["exists"]]
    assert len(exposed_existing) == exposed_mail + exposed_exist
    if exposed_existing:
        _n = len(exposed_existing)
        summary_lines.append(
            f"{_n} existing subdomain{'s' if _n != 1 else ''} exposed due to policy gaps"
        )
    # A wildcard record answers every name, so the probed names exist only
    # because of it. They are real to a receiver (sp= applies, not np=), but
    # they were not discovered, and the count above says nothing about which
    # subdomains are in use.
    wildcard = bool(raw.get("wildcard"))
    if wildcard:
        summary_lines.append(
            "This domain answers every name with an address (a wildcard record), "
            "so each probed name exists to a receiver whether or not it is in use"
        )

    # Build the "killer insight" callout
    callout = None
    if (policy and policy.lower() in ("reject", "quarantine")
            and (not sp or sp.lower() == "none")
            and exposed_mail > 0):
        callout = (
            f"This audit found {exposed_mail} active subdomain{'s' if exposed_mail != 1 else ''} "
            f"that inherit{'s' if exposed_mail == 1 else ''} your sp={sp or 'none'} policy. "
            f"{'This subdomain' if exposed_mail == 1 else 'These subdomains'} can be spoofed "
            f"despite your root domain being at p={policy}. "
            f"{'It has its own mail records, so this is a subdomain in use.' if exposed_mail == 1 else 'Each has its own mail records, so these are subdomains in use.'}"
        )
    elif not has_record and total_discovered > 0:
        callout = (
            f"Your domain has no DMARC record. All {total_discovered} discovered "
            f"subdomain{'s' if total_discovered != 1 else ''} carry no policy of their own."
        )
    elif sp and sp.lower() == "none" and exposed_existing:
        _n = len(exposed_existing)
        _names = f", {', '.join(exposed_existing)}" if _n <= 3 else ""
        callout = (
            f"Your subdomain policy gap (sp=none) affects {_n} "
            f"{'subdomain that exists' if _n == 1 else 'subdomains that exist'}{_names}."
        )

    return {
        "subdomains": subdomains,
        "summary_lines": summary_lines,
        "callout": callout,
        "total_probed": len(subdomains),
        "wildcard": wildcard,
    }


# ============================================================
# DMARC
# ============================================================


def _build_dmarcbis_card_data(readiness: Optional[Dict], record: Optional[str]) -> Optional[Dict]:
    """Transform the raw _assess_dmarcbis_readiness output into the
    checklist + suggested-record format consumed by the frontend card.

    Returns None when there is no record (nothing to assess).
    """
    if not readiness or not record:
        return None

    # Parse tags from the record for building suggestions
    tags = {}
    for part in record.split(";"):
        part = part.strip()
        if "=" in part:
            k, _, v = part.partition("=")
            tags.setdefault(k.strip().lower(), v.strip())

    deprecated = readiness.get("deprecated_tags", [])
    new_tags = readiness.get("new_tags", {})

    checklist: List[Dict[str, Any]] = []

    # 1. Valid DMARC record
    record_valid = readiness.get("record_valid", True)
    checklist.append({
        "label": "Valid DMARC record found",
        "status": "pass" if record_valid else "fail",
        "detail": None if record_valid else (
            "The DMARC record has syntax errors; RFC 9989 readiness cannot "
            "be assessed until those are fixed."
        ),
    })

    # 2. No deprecated tags (pct, rf, ri). Each entry passes through its
    # source / spec_reference so the frontend can render spec-required
    # findings differently from editorial suggestions.
    dep_names = [d["tag"] for d in deprecated]
    if dep_names:
        dep_details = [
            {
                "tag": d["tag"],
                "reason": d.get("recommendation", ""),
                "source": d.get("source", "editorial"),
                "spec_reference": d.get("spec_reference"),
            }
            for d in deprecated
        ]
        # Worst-case status across deprecated entries: spec_required
        # is rendered as "warn" (a real issue), editorial as "info".
        checklist_status = "warn" if any(d.get("source") == "spec_required" for d in deprecated) else "info"
        checklist.append({
            "label": "No removed tags (pct, rf, ri)",
            "status": checklist_status,
            "detail": ", ".join(dep_names),
            "deprecated_details": dep_details,
        })
    else:
        checklist.append({
            "label": "No removed tags (pct, rf, ri)",
            "status": "pass",
            "detail": None,
        })

    # 3. NP policy defined + precedence chain
    np_info = new_tags.get("np", {})
    p_val = tags.get("p", "none")
    sp_val = tags.get("sp")
    np_val = np_info.get("value")

    # Build the fallback chain: np → sp → p
    np_chain = []
    if np_val:
        np_chain.append({"tag": "np", "value": np_val, "active": True})
    else:
        np_chain.append({"tag": "np", "value": None, "active": False})
    if sp_val:
        np_chain.append({"tag": "sp", "value": sp_val, "active": not np_val})
    np_chain.append({"tag": "p", "value": p_val, "active": not np_val and not sp_val})

    if np_info.get("present"):
        checklist.append({
            "label": "np policy defined (non-existent domains)",
            "status": "pass",
            "detail": f"np={np_info['value']}",
            "np_chain": np_chain,
        })
    else:
        fallback_tag = "sp" if sp_val else "p"
        fallback_val = sp_val if sp_val else p_val
        checklist.append({
            "label": "np policy defined (non-existent domains)",
            # np absence is editorial: RFC 9989 §4.7 does not require
            # an explicit np tag. Render as info so the user sees this
            # as advice rather than a spec violation.
            "status": "info",
            "detail": "missing",
            "suggestion": f"np={fallback_val}",
            "np_chain": np_chain,
            "np_fallback_note": f"Non-existent subdomains currently fall back to {fallback_tag}={fallback_val}",
            "source": np_info.get("source", "editorial"),
            "spec_reference": np_info.get("spec_reference"),
            "recommendation": np_info.get("recommendation"),
        })

    # 4. PSD indicator declared
    psd_info = new_tags.get("psd", {})
    if psd_info.get("present") and psd_info.get("value") in ("y", "n"):
        checklist.append({
            "label": "PSD indicator declared",
            "status": "pass",
            "detail": f"psd={psd_info['value']}",
        })
    else:
        psd_val = psd_info.get("value")
        checklist.append({
            "label": "PSD indicator declared",
            "status": "info",
            "detail": f"psd={psd_val}" if psd_val else "u (default)",
            "note": ("Optional. RFC 9989 4.7 defaults psd= to 'u'. Publish it "
                     "only if this domain is a public suffix."),
        })

    # Overall status
    raw_status = readiness.get("status", "compatible")
    status_map = {"ready": "compliant", "needs_update": "non_compliant", "invalid": "non_compliant"}
    status = status_map.get(raw_status, "compatible")

    # Build suggested record + changes list
    changes = []
    new_record_tags = dict(tags)
    _words = ("none", "quarantine", "reject")
    # The next edit at the same policy keeps no invalid policy word, the way
    # plan_records.dmarc_repair drops them, and derives nothing from one.
    for _t in ("sp", "np"):
        _v = new_record_tags.get(_t)
        if _v is not None and _v.lower() not in _words:
            new_record_tags.pop(_t)
            changes.append({
                "type": "removed", "tag": _t,
                "reason": (f"Removed {_t}={_v}: it is not a policy word, so receivers "
                           f"ignore it (RFC 9989 section 4.7)."),
                "source": "rfc9989", "spec_reference": "RFC 9989 section 4.7",
            })
    _p_valid = (new_record_tags.get("p") or "").lower() in _words

    for dep in deprecated:
        tag_name = dep["tag"]
        if (tag_name == "pct" and (new_record_tags.get("pct") or "100").strip() != "100"):
            # pct below 100 is still honoured by RFC 7489 receivers, so
            # dropping it raises enforcement there, which is not "same
            # policy". _edit_dmarc_record keeps it for the same reason.
            continue
        if tag_name in new_record_tags:
            val = new_record_tags.pop(tag_name)
            source = dep.get("source", "editorial")
            spec_ref = dep.get("spec_reference")
            if tag_name == "pct":
                if val == "100":
                    reason = "Removed pct (RFC 9989 section C.5.2 / section A.6); value was already 100 (default)."
                else:
                    reason = f"Removed pct (RFC 9989 section C.5.2 / section A.6); was {val}%. Use t=y for testing instead."
            elif tag_name == "rf":
                reason = "Removed rf (RFC 9989 section C.5.2); only afrf was ever defined and RFC 9989 receivers will ignore the tag."
            elif tag_name == "ri":
                reason = "Removed ri (RFC 9989 section C.5.2); receivers send aggregate reports on their own schedule and RFC 9989 receivers will ignore the tag."
            else:
                reason = f"Removed {tag_name}."
            changes.append({
                "type": "removed",
                "tag": tag_name,
                "reason": reason,
                "source": source,
                "spec_reference": spec_ref,
            })

    if not np_info.get("present") and _p_valid and "np" not in new_record_tags:
        np_src_tag = "sp" if "sp" in new_record_tags else "p"
        np_value = new_record_tags.get(np_src_tag, "none")
        new_record_tags["np"] = np_value
        changes.append({
            "type": "added",
            "tag": "np",
            "reason": (
                f"Editorial suggestion (not spec-required): added np from "
                f"{np_src_tag} value to make non-existent subdomain policy "
                f"explicit. RFC 9989 section 4.7 does not require this."
            ),
            "source": np_info.get("source", "editorial"),
            "spec_reference": np_info.get("spec_reference"),
        })

    # Reconstruct in standard tag order
    tag_order = ["v", "p", "sp", "np", "adkim", "aspf", "psd", "t", "fo", "rua", "ruf"]
    parts = []
    for t in tag_order:
        if t in new_record_tags:
            parts.append(f"{t}={new_record_tags[t]}")
    for t, v in new_record_tags.items():
        if t not in tag_order:
            parts.append(f"{t}={v}")

    # An invalid p= is a decision this panel cannot make for the owner.
    suggested_record = "; ".join(parts) if changes and _p_valid else None

    # The score grades only what can fail. An info row is advice the row's
    # own note calls optional (np, psd), so counting it as a miss scored a
    # record whose one real issue is a removed tag 1/4 beside "Compatible".
    pass_count = sum(1 for c in checklist if c["status"] == "pass")
    graded_count = sum(1 for c in checklist if c["status"] in ("pass", "warn", "fail"))

    return {
        "status": status,
        "checklist": checklist,
        "pass_count": pass_count,
        "total_count": graded_count,
        "suggested_record": suggested_record,
        "changes": changes,
        "recommendations": readiness.get("recommendations", []),
    }


# Doc 104: the one scope that grades p=none by a different question.
# Mailbox providers require bulk senders to publish DMARC and accept p=none,
# so under Email Deliverability a p=none record meets the requirement. Every
# other scope grades it as a spoofing question, amber.
DELIVERABILITY_SCOPE = "deliverability"
# The scopes that ask whether mail gets delivered. Who sends as you grades
# like Inbox readiness: its reader is the same sender (2026-10-25).
INBOX_SCOPES = {DELIVERABILITY_SCOPE, "senders"}
# audit_engine._check_report_authorization's issue for an rua or ruf
# destination that has not authorized this domain's reports.
_UNAUTHORIZED_REPORT_ISSUE = "External report destination not authorized"
DMARC_P_NONE_ISSUE = "DMARC policy is none (monitoring only)"
DELIVERABILITY_P_NONE_NOTE = (
    "Mailbox providers require bulk senders to publish DMARC, and p=none meets "
    "that. Blocking forged mail is graded under Spoofing protection."
)


def _inherited_record_tags(record: Optional[str]) -> Dict[str, str]:
    """Lowercased tag=value pairs of an inherited DMARC record."""
    tags: Dict[str, str] = {}
    for part in (record or "").split(";"):
        key, sep, value = part.partition("=")
        if sep:
            tags.setdefault(key.strip().lower(), value.strip().lower())
    return tags


def _pct_below_100(value: Optional[str]) -> bool:
    try:
        return value is not None and int(value) < 100
    except ValueError:
        return False


def _rfc7489_action(policy: str, pct: Any) -> str:
    """What receivers on RFC 7489 do with failing mail under policy and pct.

    They ignore t. Section 6.6.4: the fraction pct leaves out of reject is
    quarantined, and the fraction it leaves out of quarantine gets local
    filtering only."""
    try:
        pct = 100 if pct is None else int(pct)
    except (TypeError, ValueError):
        pct = 100
    if policy == "reject":
        if pct >= 100:
            return "reject them"
        if pct <= 0:
            return "quarantine all of them (RFC 7489 section 6.6.4)"
        return f"reject {pct}% of them and quarantine the rest (RFC 7489 section 6.6.4)"
    if pct >= 100:
        return "quarantine them"
    if pct <= 0:
        return "take no action on them"
    return f"quarantine {pct}% of them and leave the rest to local filtering"


_REPORT_URI_NO_MAILTO = ("rua address missing 'mailto:'", "ruf address missing 'mailto:'")


def _report_uri_unusable(raw: Dict) -> bool:
    """True when a rua or ruf address lacks mailto:, so receivers send
    nothing to it. The engine files it as a warning issue."""
    if raw.get("rua") and raw.get("rua_usable") is False:
        # No address in rua can receive a report ("rua=mailto:").
        return True
    return any((i.get("issue") or "").startswith(_REPORT_URI_NO_MAILTO)
               for i in raw.get("issues", []))


def _no_mail_sentence(raw: Dict, with_rua: bool = True, rua_only: bool = False) -> str:
    """Say which no-mail declarations this domain makes, and only those.

    is_no_mail needs two signals, and null SPF plus p=reject is enough, so a
    domain with a working MX can arrive here. "null MX, null SPF" was then
    false beside the MX card. Without the signal list (a caller that has
    not computed it) the sentence names neither record.
    """
    signals = raw.get("no_mail_signals")
    null_mx = signals is not None and "null_mx" in signals
    null_spf = signals is not None and "null_spf" in signals
    if null_mx and null_spf:
        lead = "This domain is configured to not send or receive email (null MX, null SPF)."
        rua = ("Aggregate reporting (rua) is optional because there is no legitimate "
               "mail to monitor.")
    elif null_spf:
        lead = "This domain publishes null SPF, so it sends no email."
        rua = ("Aggregate reporting (rua) is optional because there is no outgoing mail "
               "to report on, though reports would still show forged mail sent in its name.")
    elif null_mx:
        lead = "This domain publishes a null MX, so it receives no email."
        rua = ("Aggregate reporting (rua) still shows who sends as this domain, if it "
               "sends any mail.")
    else:
        lead = "This domain declares that it does not send email."
        rua = "Aggregate reporting (rua) is optional because there is no outgoing mail to report on."
    if rua_only:
        return rua
    return f"{lead} {rua}" if with_rua else lead


def transform_dmarc(raw: Dict, tree_walk: Optional[Dict] = None, is_no_mail: bool = False,
                    scope: Optional[str] = None) -> Dict:
    # The tree walk is optional and comes back None whenever dmarc_tree_walk
    # times out or raises, while _enrich_dmarc_inheritance still sets
    # inherited_policy from its PSL fallback. The inherited branches below
    # must keep working on that path or the whole DMARC card is lost to a
    # transient DNS failure.
    tw = tree_walk or {}

    # The _dmarc lookup never completed, or the subdomain has no record of
    # its own and the org domain lookup that would have found the inherited
    # policy never completed either. Either way this audit does not know
    # what policy applies, and "No DMARC policy published" would be a claim
    # it cannot support.
    if raw.get("status") == "unavailable":
        return _lookup_unavailable_card("DMARC", raw, "DMARC record")

    # A record is published at _dmarc but its version tag does not conform,
    # so every receiver discards it. Neither of the branches below fits: "no
    # record found" contradicts what the operator can see in their zone, and
    # the has-record branch narrates a policy that is not in force.
    if raw.get("malformed_record"):
        # Receivers discard the broken record and walk up the tree, so a
        # parent's policy still applies. Build the inherited card, then say
        # the published record is broken; "no DMARC protection" would be false.
        if raw.get("is_subdomain") and raw.get("inherited_policy"):
            card = transform_dmarc({**raw, "malformed_record": None}, tree_walk, is_no_mail,
                                   scope=scope)
            _src = raw.get("inherited_from", "the organizational domain")
            card.update({
                "status": "fail",
                "pill_label": "Malformed",
                "verdict": (f"Record ignored by receivers; inherited "
                            f"{raw['inherited_policy']} from {_src} applies"),
                "record": raw["malformed_record"],
                "explanation": (
                    "A TXT record is published, but its version tag does not match "
                    "what the specification requires, so receivers discard it and "
                    f"apply the policy inherited from {_src} instead. "
                    + (card.get("explanation") or "")
                ),
                "fix": (f"Republish the TXT record at <strong>_dmarc.{_e(raw.get('domain', ''))}</strong> "
                        f"starting with exactly <strong>v=DMARC1;</strong>, or delete it "
                        f"if the inherited policy is the one you want."),
            })
            return card
        return _malformed_version_tag_card(
            "DMARC", raw, raw["malformed_record"],
            "Receivers ignore it and treat the domain as having no DMARC "
            "protection, so the anti-spoofing coverage DMARC exists to "
            "provide is not in place.",
            f"Republish the TXT record at <strong>_dmarc.{_e(raw.get('domain', ''))}</strong> "
            f"starting with exactly <strong>v=DMARC1;</strong>.",
        )

    # More than one v=DMARC1 record at _dmarc. Receivers discard them all and
    # apply no DMARC policy (RFC 9989), so no record here is the
    # policy. The engine leaves the first one in "record", and every branch
    # below reads that as the published policy: capital.net's summary said
    # p=none was monitoring, the plan said to move it to enforcement, and the
    # card said rua was missing because no tags were parsed. Like SPF, the
    # card carries no single record, no tag breakdown and no attack surface.
    _multiple = raw.get("multiple_records")
    if _multiple and raw.get("is_subdomain") and raw.get("inherited_policy"):
        # Receivers discard both records and walk up, so the parent's policy
        # applies. Build the inherited card, then say what is wrong here.
        _n = len(_multiple)
        _host = f"_dmarc.{raw.get('domain', '')}"
        _src = raw.get("inherited_from", "the organizational domain")
        card = transform_dmarc({**raw, "multiple_records": None, "record": None},
                               tree_walk, is_no_mail, scope=scope)
        card.update({
            "status": "fail",
            "pill_label": "Multiple records",
            "verdict": (f"{_n} DMARC records published, so receivers ignore them; inherited "
                        f"{raw['inherited_policy']} from {_src} applies"),
            "multiple_records": list(_multiple),
            "inherits_past_duplicates": True,
            "explanation": (
                f"This name publishes <strong>{_n}</strong> DMARC records at "
                f"<strong>{_e(_host)}</strong>. A receiver that finds more than one ignores "
                f"them all and applies the policy inherited from {_e(_src)} instead. "
                + (card.get("explanation") or "")
            ),
            "details": ([{"type": "error",
                          "text": f"{_n} v=DMARC1 records published at {_host}"}]
                        + [{"type": "info", "text": r} for r in _multiple]
                        + (card.get("details") or [])),
            "fix": (
                f"Delete all but one of the DMARC records at <strong>{_e(_host)}</strong>, "
                "or delete them all if the inherited policy is the one you want."
            ),
            "deliverability": (
                f"Receivers ignore the records at this name and apply the policy "
                f"inherited from {_src}."
            ),
        })
        return card
    if _multiple:
        _n = len(_multiple)
        _host = f"_dmarc.{raw.get('domain', '')}"
        _details = [{"type": "error",
                     "text": f"{_n} v=DMARC1 records published at {_host}"}]
        for _rec in _multiple:
            _details.append({"type": "info", "text": _rec})
        for _issue in raw.get("issues", []):
            _details.append(_issue_to_detail(_issue))
        return {
            "name": "DMARC",
            "status": "fail",
            "pill_label": "Multiple records",
            "verdict": f"{_n} DMARC records published, so no DMARC policy applies",
            "record": None,
            "multiple_records": list(_multiple),
            "configured": True,
            "explanation": (
                f"This domain publishes <strong>{_n}</strong> DMARC records at "
                f"<strong>{_e(_host)}</strong>. "
                "<a href=\"https://www.rfc-editor.org/rfc/rfc9989.html\" target=\"_blank\" rel=\"noopener\">RFC 9989</a> "
                "allows exactly one. A receiver that finds more than one ignores them all "
                "and treats the domain as having no DMARC policy, so no policy in either "
                "record applies and no aggregate reports are sent."
            ),
            "details": _details,
            "fix": (
                f"Delete all but one of the DMARC records at <strong>{_e(_host)}</strong>. "
                "Keep the one with the policy and reporting address you want."
            ),
            "fix_records": None,
            "strict_validation": _build_strict_validation(raw.get("strict_validation")),
            "legacy_validation": _build_strict_validation(raw.get("legacy_validation")),
            "spec_comparison": _build_spec_comparison(
                raw.get("strict_validation"), raw.get("legacy_validation")
            ),
            "effective_policy": None,
            "inherited_from": None,
            "attack_surface": None,
            "tag_breakdown": None,
            "record_builder": None,
            "dmarcbis_readiness": None,
            "ttl_info": format_ttl(raw.get("ttl")),
            "deliverability": (
                "Receivers apply no DMARC policy to this domain while more than one "
                "record is published."
            ),
        }

    # The only policy above this name is a registry's, published at a public
    # suffix (news24.co.za and _dmarc.co.za). The owner cannot edit that
    # record, receivers on RFC 7489 never look there, and it is not this
    # domain's policy. The card is the no-record card, for the owner's own
    # name, with one row saying what the registry publishes.
    _registry = (_registry_suffix(raw.get("domain", ""), raw.get("inherited_from"))
                 if not raw.get("record") and raw.get("inherited_policy") else None)
    if _registry:
        # mail.shop.co.za under a shop.co.za that publishes its own record:
        # the walk ran on to co.za, but RFC 7489 receivers apply shop.co.za's
        # record, and that is the record its owner changes.
        _org = _registrable_domain(raw.get("domain", ""))
        _org_rec = next((s.get("record") for s in (tw.get("steps") or [])
                         if s.get("domain") == _org and s.get("found") and s.get("record")),
                        None) if _org != (raw.get("domain") or "").lower() else None
        _org_tags = _parse_record_tags(_org_rec or "")
        _org_pol = (_org_tags.get("sp") or _org_tags.get("p") or "").lower()
        if _org_pol in ("none", "quarantine", "reject"):
            _tag = "sp" if _org_tags.get("sp") else "p"
            return transform_dmarc(
                {**raw, "inherited_from": _org, "inherited_policy": _org_pol,
                 "inherited_record": _org_rec, "applied_tag": _tag,
                 "inheritance_method": "psl"},
                {**tw, "org_domain": _org, "applied_tag": _tag,
                 "steps": [s for s in (tw.get("steps") or []) if s.get("domain") != _registry]},
                is_no_mail, scope=scope)
        _own = {k: v for k, v in raw.items()
                if k not in ("inherited_from", "inherited_policy", "inherited_record",
                             "applied_tag", "inheritance_method")}
        _own["is_subdomain"] = False
        card = transform_dmarc(_own, None, is_no_mail, scope=scope)
        _owner = _registrable_domain(raw.get("domain", ""))
        _reg_policy = raw.get("inherited_policy")
        _reg_note = _registry_policy_note(_registry, _reg_policy)
        card["details"] = [{"type": "info", "text": _reg_note}] + (card.get("details") or [])
        card["verdict"] = "No DMARC record of its own"
        card["registry_policy"] = {"suffix": _registry, "policy": _reg_policy,
                                   "record": raw.get("inherited_record")}
        card["record_builder"] = _build_record_builder({}, "", "", None, [], domain=_owner,
                                                       no_mail=is_no_mail)
        return card

    if not raw.get("record") and raw.get("inheritance_lookup_failed"):
        return _lookup_unavailable_card(
            "DMARC",
            {"lookup_target": raw.get("inheritance_lookup_target")},
            "inherited DMARC policy",
        )

    # On no-mail domains, missing rua is not a visibility gap because there is
    # no legitimate mail to monitor. Drop the issue so it stops driving the
    # status, details, fix, and downstream summaries.
    if is_no_mail and raw.get("issues"):
        raw["issues"] = [
            i for i in raw["issues"]
            if i.get("issue") != "No aggregate reporting (rua) configured"
        ]
        # The engine set raw["status"] from the issues list before this strip,
        # so a domain whose only issue was the rua gap kept a warning status
        # with nothing left on the card to show for it: every detail good or
        # info, and a Warning pill driving the Warnings tile.
        if raw.get("status") in ("error", "warning"):
            _left = [i.get("severity") for i in raw["issues"]]
            raw["status"] = ("error" if "error" in _left
                             else "warning" if "warning" in _left else "ok")

    status = _map_status(raw.get("status", "error"))
    policy = raw.get("policy", "")
    record = raw.get("record")
    pill_label = None
    # A report destination that has not authorized this domain's reports
    # (RFC 9990 section 4). Receivers still apply the record and only the
    # reports are dropped, so it grades warn like a record with no rua, not
    # fail (this replaced Doc 38's red on 2026-10-25). The engine files it as
    # an error; on this card it is a warning, on a copy of the issues.
    reports_dropped = any((i.get("issue") or "").startswith(_UNAUTHORIZED_REPORT_ISSUE)
                          for i in raw.get("issues", []))
    # The headline speaks of "the reports it asks for", which is the aggregate
    # reports: a ruf destination alone being unauthorized loses failure
    # reports almost nobody sends (#355).
    aggregate_dropped = any(d.get("type") == "rua" and d.get("authorized") is False
                            for d in raw.get("report_destinations") or [])
    if reports_dropped:
        raw = {**raw, "issues": [
            {**i, "severity": "warning"}
            if (i.get("issue") or "").startswith(_UNAUTHORIZED_REPORT_ISSUE) else i
            for i in raw["issues"]
        ]}

    # Check if this domain inherits policy (raw_dmarc fields set by
    # _enrich_dmarc_inheritance using tree walk first, PSL fallback)
    inherited = not record and raw.get("is_subdomain") and raw.get("inherited_policy")
    inherited_policy: Any = raw.get("inherited_policy") if inherited else None
    inherited_source: Any = raw.get("inherited_from") if inherited else None

    # Doc 104: under Email Deliverability an effective p=none, published or
    # inherited, is graded as meeting the mailbox providers' requirement.
    # The engine's policy issue drops to info there (a copy, so the raw
    # result other surfaces read is untouched); the rua issue keeps its
    # severity and still grades the card amber.
    _p_none_for_delivery = (
        scope in INBOX_SCOPES
        and ((inherited and inherited_policy == "none")
             or (record and not inherited and policy == "none"))
    )
    if _p_none_for_delivery and raw.get("issues"):
        raw = {**raw, "issues": [
            {**i, "severity": "info"} if i.get("issue") == DMARC_P_NONE_ISSUE else i
            for i in raw["issues"]
        ]}

    # Build verdict and override status based on policy
    if inherited:
        verdict = f"Inherited: {inherited_policy} (from {inherited_source})"
        if raw.get("inherited_policy_invalid"):
            verdict = (f"Inherited: none (from {inherited_source}, where "
                       f"{raw.get('applied_tag') or 'sp'}={raw['inherited_policy_invalid']} "
                       f"is not a valid policy)")
        if inherited_policy == "reject":
            status = "pass"
        elif inherited_policy == "quarantine":
            status = "pass"
        elif inherited_policy == "none":
            # The same reporting condition as a published p=none: the parent's
            # rua must hold a mailto: address, or the card stays amber.
            _parent_rua = _inherited_record_tags(raw.get("inherited_record")).get("rua", "")
            _parent_reports = any(u.strip().startswith("mailto:") for u in _parent_rua.split(","))
            status = "pass" if _p_none_for_delivery and (_parent_reports or is_no_mail) else "warn"
        # The parent's pct and t apply here too. pct below 100 is a warn rule
        # at the parent, and t=y asks receivers for one level less (RFC 9989
        # section 4.7); the inherited card graded both pass.
        _parent = _inherited_record_tags(raw.get("inherited_record"))
        if status == "pass" and inherited_policy in ("reject", "quarantine") and (
                _parent.get("t") == "y" or _pct_below_100(_parent.get("pct"))):
            status = "warn"
        # DMARC without a usable rua is amber at the organizational domain,
        # and the record that applies here is the same one (#455).
        _inherited_no_reports = (not is_no_mail and raw.get("inherited_record")
                                 and not _rua_has_mailbox(_parent.get("rua")))
        if status == "pass" and _inherited_no_reports and not _p_none_for_delivery:
            status = "warn"
        # Its reports go to a destination that has not authorized the
        # parent's reports: amber, as at the parent (#454).
        if status == "pass" and aggregate_dropped:
            status = "warn"
        if inherited_policy in ("reject", "quarantine") and _parent.get("t") == "y":
            verdict = (f"Inherited: {inherited_policy} with t=y (from {inherited_source}, "
                       + ("RFC 9989 receivers quarantine instead)" if inherited_policy == "reject"
                          else "RFC 9989 receivers take no action)"))
        pill_label = "Inherited"
    elif not record:
        verdict = "No DMARC policy published"
        status = "fail"
        pill_label = "Missing"
    elif policy in ("reject", "quarantine"):
        pct = raw.get("pct", 100)
        if pct is None:
            pct = 100
        # pct=0 is not a flat "enforcement is off". RFC 9989 section C.5.2
        # removed the pct tag, and the same report warns that RFC 9989 receivers
        # ignore it, so an unqualified claim contradicts the tool's own tag
        # breakdown and the RFC 9989 Readiness metric on the cover. The split
        # between receiver populations is the fact; state it.
        #
        # What the unselected fraction gets differs by policy, and reading it as
        # "nothing" for both was wrong for reject. RFC 7489 section 6.6.4: "If
        # the email is not subject to the 'reject' policy (due to the 'pct'
        # tag), the Mail Receiver SHOULD treat the email as though the
        # 'quarantine' policy applies." So p=reject with pct=0 is not zero
        # enforcement, it is full quarantine on RFC 7489 receivers and full
        # reject on RFC 9989 ones. Only quarantine degrades to nothing, where
        # the same section sends the unselected fraction to "local message
        # classification as normal".
        # The verdict leads with what happens to failing mail and states the
        # weaker of the two receiver populations, because that is the coverage
        # the operator can actually count on. The RFC 7489 against RFC 9989
        # split is the reason for the number, not the verdict, so it goes to a
        # detail row where there is room to say it. The old verdict carried the
        # whole split inline and ran to 132 characters against roughly 45 for
        # every other verdict on this card.
        _pct_raw = raw.get("pct")
        if policy == "reject":
            verdict = "p=reject (authentication failures are rejected)"
            _disabled = (
                f"p=reject with pct={_pct_raw} (failing mail is quarantined, "
                "not rejected)"
            )
            _partial = (
                f"p=reject with pct={pct} ({pct}% of failing mail is rejected, "
                "the rest quarantined)"
            )
        else:
            verdict = "p=quarantine (failures sent to spam)"
            _disabled = (
                f"p=quarantine with pct={_pct_raw} (failing mail is not "
                "quarantined)"
            )
            _partial = (
                f"p=quarantine with pct={pct} ({pct}% of failing mail is "
                "quarantined, the rest is not)"
            )
        # An enforcing policy is only a pass when it applies to all failing
        # mail. pct is what receivers act on, so it decides the status here
        # and is not merely appended to the sentence. A missing rua still
        # does not downgrade a policy that really is enforcing.
        #
        # p=reject with pct=0 is a warn, not a fail: every receiver population
        # acts on every failing message, one quarantining where the other
        # rejects. Grading that a failure put a red card on a domain whose
        # failing mail is universally enforced against.
        #
        # p=quarantine with pct=0 grades the way p=none does, warn, because
        # it is never less protective than p=none.
        # RFC 7489 receivers do nothing for either. RFC 9989 receivers ignore
        # pct and quarantine everything, so it is better there. This branch
        # used to grade it fail unconditionally, which put a redder card on
        # the strictly stronger of the two records and never looked at rua.
        # The colour is a protection grade on every other row of this card,
        # and the pct detail row now says exactly what each receiver does, so
        # the colour does not have to carry "you think you are enforcing" on
        # its own.
        if pct <= 0:
            verdict = _disabled
            status = "warn"
        elif pct < 100:
            verdict = _partial
            status = "warn"
        elif not raw.get("rua") and not is_no_mail:
            # Amber, not green and not red. The policy is enforcing and the
            # record is compliant, since rua is OPTIONAL in RFC 7489 section
            # 6.3 and RFC 9989, so this is not a failure. But the owner cannot
            # see what their own policy is doing, and a green card would say
            # there is nothing to look at.
            #
            # On a no-mail domain there is no legitimate mail to monitor, so
            # there is nothing for a report to show. The card says as much in
            # its explanation and in an info detail row; grading it amber as
            # well contradicted both.
            status = "warn"
        else:
            status = "pass"
    elif policy == "none":
        verdict = "p=none (monitoring only, no enforcement)"
        # Warn with or without rua. A published record that enforces nothing
        # and reports nothing is weak, not broken: Doc 38 puts p=none and a
        # missing rua both under warn, and the details say what is missing.
        # Under Email Deliverability p=none meets the requirement (Doc 104),
        # and only a missing rua keeps it amber, as at an enforcing policy.
        if _p_none_for_delivery and (
                (raw.get("rua") and not _report_uri_unusable(raw)) or is_no_mail):
            status = "pass"
        else:
            status = "warn"
    else:
        verdict = f"Policy: {policy}" if policy else "Invalid record"
        status = "fail"

    # t=y (RFC 9989 section 4.7) asks receivers for one level below p. The
    # verdict said "failures are rejected" beside the warning row saying
    # receivers treat the record as quarantine. RFC 7489 receivers ignore t,
    # so the published policy still applies there.
    # RFC 9989 receivers ignore pct, so t=y decides what they do whatever pct
    # says; pct only changes what RFC 7489 receivers do, which the
    # explanation and the pct row state.
    _testing = (bool(record) and not inherited and raw.get("t") == "y"
                and policy in ("reject", "quarantine"))
    _pct_low = raw.get("pct") is not None and _pct_below_100(str(raw.get("pct")))
    if _testing:
        _with = f"with pct={raw.get('pct')} and t=y" if _pct_low else "with t=y"
        verdict = (f"p=reject {_with} (RFC 9989 receivers quarantine instead)"
                   if policy == "reject"
                   else f"p=quarantine {_with} (RFC 9989 receivers take no action)")

    # Fail only on what invalidates the record: a fatal syntax problem or an
    # engine error. What receivers ignore under RFC 9989 section 4.8 (unknown
    # tags, malformed optional values) arrives as a warning and grades warn:
    # the record stays valid and p= still applies.
    if record and not inherited:
        syntax = raw.get("syntax_errors", [])
        has_fatal_syntax = any(se.get("severity") == "error" for se in syntax)
        has_engine_errors = any(
            i.get("severity") == "error" for i in raw.get("issues", [])
        )
        if has_fatal_syntax or has_engine_errors:
            status = "fail"
        elif status == "pass" and (syntax or reports_dropped
                                   or _psd_on_ordinary_domain(raw)
                                   or _report_uri_unusable(raw)
                                   or any(d.get("exists") is False and d.get("type") == "rua"
                                          for d in raw.get("report_destinations") or [])
                                   or (raw.get("t") == "y"
                                       and policy in ("reject", "quarantine"))):
            # A rua or ruf without mailto: gets no reports, and t=y asks
            # receivers to apply one level less than p (RFC 9989 section
            # 4.7). The card carried the warning row and still said pass.
            status = "warn"
        # sp weaker than p is one of Doc 38's warn rules: the root enforces
        # and its subdomains get less. np weaker than p is the same gap for
        # subdomains that do not exist, and the readiness tile already
        # reads it as one.
        _rank = {"none": 0, "quarantine": 1, "reject": 2}
        if status == "pass" and policy in _rank and any(
                raw.get(t) in _rank and _rank[raw[t]] < _rank[policy]
                for t in ("sp", "np")):
            status = "warn"

    # RFC 9989 §4.10.1 policy recovery: invalid p/sp/np with valid
    # rua= is treated as p=none by RFC 9989 receivers but may be
    # ignored by RFC 7489 receivers. Surface this distinctly so the
    # user sees it as a spec-recovery state, not as a clean p=none.
    if record and not inherited and raw.get("policy_recovery_applied"):
        pill_label = "Recovery"
        verdict = (
            "Spec recovery applied (RFC 9989 section 4.10.1): invalid value "
            "masked by rua fallback, treated as p=none."
        )
        if status != "fail":
            status = "warn"

    # Build explanation
    if inherited:
        applied_tag = raw.get("applied_tag", "p")
        tag_label = {"sp": "subdomain policy (sp=)", "np": "non-existent subdomain policy (np=)", "p": "domain policy (p=)"}.get(applied_tag, f"{applied_tag}=")
        _method = raw.get("inheritance_method", "psl")
        if _method == "tree_walk":
            _method_note = (
                " Policy was discovered via the "
                "<a href=\"https://www.rfc-editor.org/rfc/rfc9989.html\" target=\"_blank\" rel=\"noopener\">RFC 9989</a> "
                "DNS tree walk. " + ARTICLE_DMARCBIS
            )
        else:
            _method_note = (
                " Policy was discovered via the organizational domain fallback defined in "
                "<a href=\"https://datatracker.ietf.org/doc/html/rfc7489#section-6.6.3\" target=\"_blank\" rel=\"noopener\">RFC 7489 section 6.6.3</a> "
                "using the Public Suffix List."
            )
        _best_practice = (
            ""
        )
        # t=y at the parent applies here too (RFC 9989 section 4.7).
        _parent_tags = _inherited_record_tags(raw.get("inherited_record"))
        _inherited_testing = (inherited_policy in ("reject", "quarantine")
                              and _parent_tags.get("t") == "y")
        _inherited_testing_sentence = (
            "That record sets t=y, so receivers on RFC 9989 "
            + ("quarantine messages that fail both SPF and DKIM alignment instead of "
               "rejecting them" if inherited_policy == "reject"
               else "take no action on messages that fail authentication")
            + " (<a href=\"https://datatracker.ietf.org/doc/html/rfc9989#section-4.7\" "
            "target=\"_blank\" rel=\"noopener\">RFC 9989 section 4.7</a>). Receivers still "
            "on RFC 7489 ignore t"
            + (f" but apply pct={_parent_tags.get('pct')} to those messages: they "
               if _pct_below_100(_parent_tags.get("pct")) else " and ")
            + f"{_rfc7489_action(inherited_policy, _parent_tags.get('pct'))}."
        ) if _inherited_testing else ""
        if inherited_policy == "reject":
            explanation = (
                f"This subdomain has no DMARC record at "
                f"<strong>_dmarc.{_e(raw.get('domain', ''))}</strong>, but inherits "
                f"<strong>p=reject</strong> from the organizational domain "
                f"<strong>{_e(inherited_source)}</strong> via the {tag_label} tag. "
                + (_inherited_testing_sentence if _inherited_testing else
                   "Messages that fail both SPF and DKIM alignment will be rejected.")
                + _method_note + _best_practice
            )
        elif inherited_policy == "quarantine":
            explanation = (
                f"This subdomain has no DMARC record at "
                f"<strong>_dmarc.{_e(raw.get('domain', ''))}</strong>, but inherits "
                f"<strong>p=quarantine</strong> from the organizational domain "
                f"<strong>{_e(inherited_source)}</strong> via the {tag_label} tag. "
                + (_inherited_testing_sentence if _inherited_testing else
                   "Messages that fail authentication will be routed to the spam folder.")
                + _method_note + _best_practice
            )
        elif inherited_policy == "none":
            explanation = (
                f"This subdomain has no DMARC record at "
                f"<strong>_dmarc.{_e(raw.get('domain', ''))}</strong>, but inherits "
                f"<strong>p=none</strong> from the organizational domain "
                f"<strong>{_e(inherited_source)}</strong> via the {tag_label} tag. "
                f"This is monitoring only; receivers take no enforcement action, but aggregate reports "
                f"provide visibility into authentication results."
                + _method_note + _best_practice
            )
        else:
            explanation = (
                f"This subdomain inherits DMARC policy <strong>{_e(inherited_policy)}</strong> "
                f"from the organizational domain <strong>{_e(inherited_source)}</strong>."
                + _method_note + _best_practice
            )
    elif not record:
        explanation = (
            f"No DMARC record was found at <strong>_dmarc.{_e(raw.get('domain', ''))}</strong>. "
            f"Without DMARC, there is no policy telling receivers how to handle messages that fail authentication. "
            f"Google, Yahoo, and Microsoft (Outlook.com) require a "
            f"<a href=\"https://www.rfc-editor.org/rfc/rfc9989.html\" target=\"_blank\" rel=\"noopener\">DMARC</a> "
            f"record from senders of 5,000 or more messages a day to their users, and say "
            f"non-compliant mail may be rate limited, blocked, or sent to spam."
        )
    elif policy == "none":
        explanation = (
            "Your DMARC policy is set to <strong>p=none</strong> (monitoring mode). "
            "The record is valid. p=none asks receivers to take no action on failing mail. "
            "It is the usual starting point for collecting aggregate reports. "
            "To stop spoofing, move to an enforcement policy "
            "(<strong>p=quarantine</strong> or <strong>p=reject</strong>) once your legitimate "
            "mail streams are aligned."
        )
    elif policy == "quarantine":
        explanation = (
            "The enforcing DMARC policy <strong>p=quarantine</strong> requests that mail receivers "
            "send messages to spam when neither SPF nor DKIM passes with an aligned domain. "
            "Only one of SPF or DKIM needs to pass with alignment for the message to pass DMARC. "
            "DKIM is the more resilient mechanism because it survives mail forwarding."
        )
    elif policy == "reject":
        explanation = (
            "The enforcing DMARC policy <strong>p=reject</strong> requests that mail receivers "
            "reject messages outright when neither SPF nor DKIM passes with an aligned domain. "
            "Only one of SPF or DKIM needs to pass with alignment for the message to pass DMARC. "
            "DKIM is the more resilient mechanism because it survives mail forwarding."
        )
    else:
        explanation = f"DMARC record found but the policy value is unexpected: '{_e(str(policy))}'."
    if _testing and not inherited and record and not raw.get("policy_recovery_applied"):
        _lower = "p=quarantine" if policy == "reject" else "p=none"
        explanation += (
            " <strong>t=y is set.</strong> "
            "<a href=\"https://datatracker.ietf.org/doc/html/rfc9989#section-4.7\" "
            "target=\"_blank\" rel=\"noopener\">RFC 9989 section 4.7</a> asks receivers to "
            f"apply one level below the published policy, so receivers on RFC 9989 treat this "
            f"record as {_lower}"
            + (", and they ignore pct" if _pct_low else "")
            + ". Receivers still on RFC 7489 ignore t"
            + (f" but apply pct={raw.get('pct')} to messages that fail: they "
               f"{_rfc7489_action(policy, raw.get('pct'))}."
               if _pct_low else f" and apply p={_e(str(policy))}.")
            + " Remove t=y once your reports show no legitimate failures."
        )

    # Reporting note
    if record and not raw.get("rua") and not is_no_mail:
        if policy in ("quarantine", "reject"):
            explanation += (
                " <strong>Warning:</strong> No aggregate reporting (rua) is configured. "
                "You are enforcing a policy without seeing who is being affected. "
                "If a legitimate sender (like a payroll system or CRM) fails authentication, "
                "you will not know until users report missing email."
            )
        else:
            explanation += (
                " <strong>Note:</strong> No aggregate reporting (rua) is configured. "
                "Without rua, you have no visibility into who is sending as your domain "
                "or whether authentication is passing."
            )
    elif record and is_no_mail and policy in ("quarantine", "reject"):
        explanation += " " + _no_mail_sentence(raw)

    # Details
    details: List[Dict[str, Any]] = []
    _unauth_reports = []
    if inherited:
        applied_tag = tw.get("applied_tag", "p")
        if inherited_policy == "reject":
            details.append({"type": "good", "text": f"Effective policy: reject (inherited from {inherited_source})"})
        elif inherited_policy == "quarantine":
            details.append({"type": "good", "text": f"Effective policy: quarantine (inherited from {inherited_source})"})
        elif inherited_policy == "none":
            details.append({"type": "info" if _p_none_for_delivery else "warning",
                            "text": f"Effective policy: none (inherited from {inherited_source})"})

        _detail_method = "DNS tree walk" if raw.get("inheritance_method") == "tree_walk" else "organizational domain lookup"
        details.append({"type": "info", "text": f"No record at _dmarc.{raw.get('domain', '')}. Policy found via {_detail_method}"})
        details.append({"type": "info", "text": f"Applied tag: {applied_tag}= from {inherited_source}"})

        if tw.get("org_domain"):
            details.append({"type": "info", "text": f"Organizational domain: {tw['org_domain']}"})

        _inh_rua = _inherited_record_tags(raw.get("inherited_record")).get("rua")
        _inh_dests = [d for d in raw.get("report_destinations") or [] if d.get("type") == "rua"]
        _unauth_reports = [
            {"address": d["address"], "domain": d["domain"],
             "auth_host": f"{inherited_source}._report._dmarc.{d['domain']}"}
            for d in raw.get("report_destinations") or []
            if d.get("authorized") is False
        ]
        if is_no_mail:
            pass
        elif not _rua_has_mailbox(_inh_rua):
            details.append({"type": "warning",
                            "text": f"No usable aggregate reporting (rua) in the record at {inherited_source}"})
        elif any(d.get("authorized") is False for d in _inh_dests):
            _bad = [d for d in _inh_dests if d.get("authorized") is False]
            details.append({"type": "warning",
                            "text": (f"Aggregate reporting (rua): {len(_bad)} destination"
                                     f"{'s' if len(_bad) != 1 else ''} not authorized for "
                                     f"{inherited_source} (reports silently dropped)")})

    elif record:
        if raw.get("policy_recovery_applied"):
            details.append({
                "type": "warning",
                "text": (
                    "A policy value is not valid. Because the record has a report "
                    "address, receiving mail servers treat it as p=none (RFC 9989 "
                    "section 4.10.1, RFC 7489 section 6.6.3). Fix the value so the "
                    "record states its policy."
                ),
            })
        elif policy == "reject":
            details.append({"type": "good", "text": "Policy p=reject: authentication failures are rejected"})
        elif policy == "quarantine":
            details.append({"type": "good", "text": "Policy p=quarantine: authentication failures are sent to spam"})
        elif policy == "none":
            details.append({"type": "info" if _p_none_for_delivery else "warning",
                            "text": "Policy p=none: monitoring only, no enforcement requested"})

        report_dests = raw.get("report_destinations")
        # Destinations that have not authorized this domain's reports, for the
        # plan row that says how to fix it (RFC 9990 section 4).
        _unauth_reports = [
            {"address": d["address"], "domain": d["domain"],
             "auth_host": f"{raw.get('domain', '')}._report._dmarc.{d['domain']}"}
            for d in (report_dests or [])
            if d.get("authorized") is False
        ]
        if raw.get("rua") and raw.get("rua_usable") is False:
            details.append({"type": "warning",
                            "text": "Aggregate reporting (rua) names no mailbox, so no report can arrive"})
        elif report_dests and raw.get("rua"):
            rua_dests = [d for d in report_dests if d["type"] == "rua"]
            unauthorized = [d for d in rua_dests if d.get("authorized") is False]
            if unauthorized:
                details.append({
                    "type": "warning",
                    "text": (
                        f"Aggregate reporting (rua): {len(rua_dests)} destination{'s' if len(rua_dests) != 1 else ''}, "
                        f"{len(unauthorized)} not authorized (reports silently dropped)"
                    ),
                })
            else:
                details.append({
                    "type": "good",
                    "text": f"Aggregate reporting (rua): {len(rua_dests)} destination{'s' if len(rua_dests) != 1 else ''}, all authorized",
                })
        elif raw.get("rua") and raw.get("report_auth_indeterminate"):
            details.append({
                "type": "info",
                "text": (
                    "Aggregate reporting (rua) is configured. The check of whether "
                    "each destination has authorized this domain did not finish, so "
                    "those destinations were not verified"
                ),
            })
        elif raw.get("rua"):
            details.append({"type": "good", "text": "Aggregate reporting (rua) is configured"})
        elif is_no_mail:
            details.append({"type": "info", "text": "Aggregate reporting (rua) not configured (optional for non-mail domain)"})
        else:
            details.append({"type": "warning", "text": "No aggregate reporting (rua) configured"})

        # The engine says this itself, in _check_report_authorization, and
        # that issue is merged into the details above. Saying it here too
        # printed the same note twice, three lines apart. Said here only
        # when the authorization check produced nothing, which is when the
        # engine's sentence never reaches the card.
        if raw.get("ruf") and not raw.get("ruf_provider_note"):
            details.append({
                "type": "info",
                "text": (
                    "Forensic reporting (ruf) is configured. Most mailbox providers "
                    "do not send failure reports because of PII concerns."
                ),
            })

        if raw.get("sp"):
            sp_val = raw["sp"]
            # Flag sp=none when p= is enforcing as a contradiction
            if sp_val == "none" and policy in ("quarantine", "reject"):
                details.append({"type": "warning", "text": f"Subdomain policy sp=none contradicts your p={policy} enforcement. Subdomains are unprotected."})
            else:
                details.append({"type": "info", "text": f"Subdomain policy: sp={sp_val}"})

        pct = raw.get("pct")
        if pct is not None and 0 <= pct < 100:
            # This row is where the two receiver populations get named. It used
            # to read "policy applied to only N% of failing messages" for both
            # policies, which is wrong for reject: RFC 7489 section 6.6.4 sends
            # the unselected fraction to quarantine rather than to nothing.
            if policy == "none":
                _pct_text = (
                    "pct has no effect at p=none: there is no action to apply to a "
                    "fraction of failing mail. Remove it; RFC 9989 removed the tag."
                )
            elif policy == "reject":
                _pct_text = (
                    f"pct={pct}: RFC 7489 receivers reject the selected fraction and "
                    "quarantine the rest (RFC 7489 section 6.6.4); RFC 9989 receivers "
                    + ("ignore pct and, because t=y is set, quarantine all of them."
                       if raw.get("t") == "y" else "ignore pct and reject all of them.")
                )
            else:
                _seven = (
                    f"apply the policy to {pct}% of failing messages and leave "
                    "the rest to local filtering"
                    if pct else "enforce on no mail at all"
                )
                _pct_text = (
                    f"pct={pct}: RFC 7489 receivers {_seven}. RFC 9989 receivers "
                    + ("ignore pct, because pct is removed in RFC 9989, and take no "
                       "action on any of them, because t=y is set."
                       if raw.get("t") == "y" else
                       "ignore pct and quarantine all of them, because pct is removed "
                       "in RFC 9989.")
                )
            details.append({"type": "warning", "text": _pct_text + " " + ARTICLE_DMARCBIS,
                            "tag": "pct", "html": True})

        # Append all issues from the audit engine (syntax_errors already merged into issues)
        for issue in raw.get("issues", []):
            # At an enforcing policy the explanation and the row above already
            # say rua is missing; the engine's longer version was a third copy.
            if (policy in ("quarantine", "reject")
                    and issue.get("issue") == "No aggregate reporting (rua) configured"):
                continue
            details.append(_issue_to_detail(issue))
    else:
        for issue in raw.get("issues", []):
            details.append(_issue_to_detail(issue))

    details = _dedupe_details(details)
    if _p_none_for_delivery:
        details.insert(0, {"type": "info", "text": DELIVERABILITY_P_NONE_NOTE})
    if not record and not inherited:
        # The no-record explanation states the Google and Yahoo requirement,
        # and the engine's issue and its business-risk callout carry the same
        # sentence. The card showed it three times; once is enough.
        details = [_without_google_yahoo(d) for d in details]

    # Fix
    domain_name = raw.get("domain", "")
    if inherited:
        if inherited_policy == "none":
            fix = (
                f"The inherited policy from <strong>{_e(inherited_source)}</strong> is p=none (monitoring only). "
                f"This provides no enforcement against spoofing."
            )
        else:
            # quarantine or reject inherited, no fix needed
            fix = None
    elif not record:
        if is_no_mail:
            fix = (
                f"{_no_mail_sentence(raw, with_rua=False)} To protect against spoofing, "
                f"publish a DMARC record at <strong>_dmarc.{_e(domain_name)}</strong> with "
                f"<strong>p=reject</strong>. "
                + _no_mail_sentence(raw, rua_only=True)
            )
        else:
            fix = (
                f"Publish a DMARC TXT record at <strong>_dmarc.{_e(domain_name)}</strong> with <strong>p=none</strong>. "
                f"Add an <strong>rua=</strong> reporting address: either your own mailbox "
                f"(reports arrive as compressed XML) or a DMARC reporting service that provides a dashboard."
            )
    elif reports_dropped and status != "fail":
        # The fix names the destination that has to authorize the reports,
        # ahead of a pct or tag warning (knoxville.org, PR #128).
        fix = _first_fix([i for i in raw.get("issues", [])
                          if (i.get("issue") or "").startswith(_UNAUTHORIZED_REPORT_ISSUE)])
    elif raw.get("syntax_errors") or any(i.get("severity") == "error" for i in raw.get("issues", [])):
        # Prioritize syntax/error fixes over generic policy advice, and an
        # error over a warning: the fix names what fails the card. A pct
        # warning used to win over an unauthorized rua on knoxville.org, so a
        # red card's fix said "Remove the pct tag".
        _errors = [i for i in raw.get("syntax_errors", []) + raw.get("issues", [])
                   if i.get("severity") == "error"]
        fix = (_first_fix(_errors) or _first_fix(raw.get("syntax_errors", []))
               or _first_fix(raw.get("issues", [])))
    elif policy == "none":
        if is_no_mail:
            fix = (
                "This domain does not send email. A monitoring policy (p=none) provides "
                "no protection against spoofing. Upgrade to <strong>p=reject</strong> to "
                "reject all mail that fails authentication. Reporting is optional because "
                "there is no legitimate mail to monitor."
            )
        elif _report_uri_unusable(raw):
            fix = (
                "Give rua a working address first (mailto: followed by a mailbox); as "
                "published it receives no reports, so there is nothing to review. "
                "Then review the reports until every legitimate sender aligns before "
                "moving to p=quarantine."
            )
        elif not raw.get("rua"):
            fix = (
                "Add an rua address first; without it there are no reports to review. "
                "Then review them until every legitimate sender aligns before moving "
                "to p=quarantine."
            )
        else:
            fix = (
                "Review your DMARC aggregate reports to identify all legitimate senders and confirm "
                "they pass SPF or DKIM with aligned domains. Once you are confident in your sender "
                "inventory, move to an enforcement policy (<strong>p=quarantine</strong> or <strong>p=reject</strong>)."
            )
    else:
        fix = _first_fix(raw.get("issues", []))

    # For inherited policy, show the parent's record
    display_record = record
    if inherited and not display_record and raw.get("inherited_record"):
        # The record that applies, which is not always the first one the
        # walk met: with records at two ancestor levels the organizational
        # domain's is selected (RFC 9989 section 4.10.2), and showing the
        # nearer one built the breakdown and the plan from the wrong record
        # (#349).
        display_record = raw["inherited_record"]
    if inherited and not display_record:
        # Pull record from tree walk steps
        for step in (tw.get("steps") or []):
            if step.get("found") and step.get("record"):
                display_record = step["record"]
                break

    # No copy-paste fix_records for DMARC -- requires choosing a reporting
    # address and understanding the enforcement path.
    fix_records = None

    # Build tag-by-tag breakdown + combo warnings + health verdict
    breakdown_record = display_record or record
    tag_breakdown: Optional[Dict[str, Any]] = None
    if breakdown_record:
        tags_list = _build_dmarc_tag_breakdown(breakdown_record, raw)
        # Parse tags for combo detection
        _parsed = {}
        for part in breakdown_record.split(";"):
            part = part.strip()
            if "=" in part:
                k, _, v = part.partition("=")
                _parsed.setdefault(k.strip().lower(), v.strip())
        _pol = _parsed.get("p", "").lower()
        # An rua that names no mailbox reports nothing, so every reading
        # below treats it as absent: the "No aggregate reporting" warning,
        # its plan row and the health verdict (#456, #457).
        _rua_dead = "rua" in _parsed and not _rua_has_mailbox(_parsed["rua"])
        if _rua_dead:
            _parsed = {k: v for k, v in _parsed.items() if k != "rua"}
        config_warnings = _detect_dangerous_combinations(
            _parsed, _pol, is_no_mail=is_no_mail, domain=raw.get("domain", ""))
        if _rua_dead:
            for w in config_warnings:
                if w.get("title") == "No aggregate reporting":
                    w["text"] = ("The rua tag names no mailbox (mailto: followed by an "
                                 "address), so no aggregate report can arrive. "
                                 + w["text"].split(". ", 1)[-1])
        # At an enforcing policy the explanation and one detail already say rua
        # is missing. The warning stays in the list, because the health verdict,
        # the roadmap and the summary read it, but it is not printed again.
        if policy in ("quarantine", "reject"):
            for w in config_warnings:
                if w.get("title") == "No aggregate reporting":
                    w["hidden"] = True
        health = _calculate_dmarcbis_health(_parsed, _pol, config_warnings)
        # "Ready" is for a record with nothing left to fix. Never beside a
        # card that fails, a record receivers read as p=none by policy
        # recovery, an sp or np that is not a policy word, or characters
        # between tags that RFC 9989 section 4.8 does not allow (#457).
        _not_ready = []
        if status == "fail":
            _not_ready.append("The DMARC card fails")
        if raw.get("policy_recovery_applied") and not inherited:
            _not_ready.append("Policy recovery applied")
        for _t in ("sp", "np"):
            if _t in _parsed and _parsed[_t].lower() not in ("none", "quarantine", "reject"):
                _not_ready.append(f"{_t}={_parsed[_t]} is not a policy")
        if any(not (" " <= c <= "~" or c == "\t") for c in breakdown_record):
            _not_ready.append("Characters receivers cannot parse")
        if _not_ready and health.get("status") in ("ready", "compatible"):
            health = {
                "status": "attention",
                "label": "Needs Attention",
                "color": "amber",
                "summary": f"This record needs a fix first: {_not_ready[0].lower()}.",
                "reasons": _not_ready,
            }
        _domain = raw.get("domain", "")
        # An inherited record lives at the organizational domain, so every
        # edit to it is published there. Built for the subdomain's name, the
        # Deployment box told mail.github.com to publish github.com's
        # p=quarantine record at _dmarc.mail.github.com, which would replace
        # the sp=reject it inherits with quarantine.
        _record_home = inherited_source if inherited else _domain
        migration = _build_migration_path(_parsed, _pol, health["status"], domain=_record_home,
                                          no_mail=is_no_mail)
        why_dmarcbis = _build_why_dmarcbis(_parsed, _pol, health["status"], domain=_domain)
        record_builder = _build_record_builder(
            _parsed, _pol, health["status"], breakdown_record,
            config_warnings, domain=_record_home, no_mail=is_no_mail,
        )
        if inherited:
            record_builder["deploy"]["inherited_from"] = inherited_source
            record_builder["deploy"]["inherited_policy"] = inherited_policy
        tag_breakdown = {
            "health": health,
            "tags": tags_list,
            "config_warnings": config_warnings,
            "migration": migration,
            "record_builder": record_builder,
            "why_dmarcbis": why_dmarcbis,
        }

    # Doc 92: "Misconfigured: This record has critical issues" belongs to a
    # DMARC card that fails. Under an amber card (p=reject; sp=none is a
    # critical config warning, and a valid record) it contradicted the card
    # beside it, so the breakdown says "Needs Attention" there instead.
    _health = (tag_breakdown or {}).get("health") or {}
    if _health.get("status") == "misconfigured" and status != "fail":
        _worst = next((w for w in ((tag_breakdown or {}).get("config_warnings") or [])
                       if w.get("level") == "critical"), None)
        _first = (_worst["text"].split(".")[0] + ".") if _worst and _worst.get("text") else ""
        _health.update({
            "status": "attention",
            "label": "Needs Attention",
            "color": "amber",
            "summary": f"This record works but needs attention. {_first}".strip(),
        })

    # Record builder for "no record" case (tag_breakdown is None)
    _domain = raw.get("domain", "")
    if not tag_breakdown:
        no_record_builder = _build_record_builder({}, "", "", None, [], domain=_domain)
    else:
        no_record_builder = None

    # Deliverability context
    if not record and not inherited:
        # The Google and Yahoo sentence is all this callout may say, and the
        # no-record explanation above already says it with its link. Once per
        # card (Doc 46), so the callout stays empty here.
        _deliverability = None
    elif inherited and inherited_policy == "none":
        _deliverability = (
            "Your inherited p=none policy means receivers make their own judgment about suspicious "
            "email from your domain. Gmail and Yahoo may filter or delay messages that fail "
            "authentication. Moving toward enforcement protects your sending reputation."
        )
    elif policy == "none":
        _deliverability = (
            "With p=none, receivers apply their own filtering to mail that fails. Google, "
            "Yahoo, and Microsoft (Outlook.com) require a DMARC record from bulk senders, and p=none satisfies that "
            "requirement."
        )
    elif policy == "quarantine":
        _deliverability = (
            "Receivers are asked to quarantine mail that fails DMARC, so spoofed mail "
            "lands in spam."
        )
    elif policy == "reject":
        _deliverability = (
            "Receivers are asked to reject mail that fails DMARC. Google, Yahoo, and Microsoft (Outlook.com) require a DMARC record from bulk senders; "
            "an enforcing policy also lets receivers act on mail that fails."
        )
    else:
        _deliverability = None

    return {
        "name": "DMARC",
        "status": status,
        "pill_label": pill_label,
        "verdict": verdict,
        "record": display_record,
        "configured": bool(record) or bool(inherited),
        "explanation": explanation,
        "details": details,
        "fix": fix,
        "fix_records": fix_records,
        "strict_validation": _build_strict_validation(raw.get("strict_validation")),
        "legacy_validation": _build_strict_validation(raw.get("legacy_validation")),
        "spec_comparison": _build_spec_comparison(
            raw.get("strict_validation"), raw.get("legacy_validation")
        ),
        # The policy receivers apply to this name. With a record of its own
        # that is its p=. Inherited, it is what the tree walk resolved (sp,
        # or np for a name that does not exist, then p), the same value the
        # "Effective policy" detail above states. Every surface that judges
        # the audited name reads this, not the p= of the record displayed.
        "effective_policy": (inherited_policy if inherited else (policy or "").lower() or None),
        "inherited_from": inherited_source if inherited else None,
        "attack_surface": _build_attack_surface(raw, display_record or record, is_no_mail=is_no_mail,
                                                usable=status != "fail",
                                                direct_policy=inherited_policy if inherited else None),
        "tag_breakdown": tag_breakdown,
        "record_builder": no_record_builder,
        "dmarcbis_readiness": _build_dmarcbis_card_data(
            raw.get("dmarcbis_readiness"), raw.get("record")
        ),
        "ttl_info": format_ttl(raw.get("ttl")),
        "deliverability": _deliverability,
        "unauthorized_reports": _unauth_reports,
        # Doc 104: set when this card is green only because the
        # deliverability scope grades p=none as meeting the providers'
        # requirement, so the page, the PDF and the tests can tell it from
        # a pass earned under the spoofing rules.
        # Some report destination has not authorized the reports, so they
        # are dropped while the policy still applies.
        "reports_dropped": reports_dropped,
        "aggregate_reports_dropped": aggregate_dropped,
        "graded_for_scope": (scope if _p_none_for_delivery and status == "pass" else None),
    }


# ============================================================
# RFC 9989 Strict Validation
# ============================================================

_SV_CATEGORY_LABELS = {
    "record_structure": "Record Structure",
    "uri_validation": "URI Validation",
    "external_auth": "External Authorization",
    "tag_values": "Tag Values",
    "dns_integrity": "DNS Integrity",
}

# Display order for categories
_SV_CATEGORY_ORDER = ["record_structure", "uri_validation", "external_auth", "tag_values", "dns_integrity"]


def _build_strict_validation(sv: Optional[Dict]) -> Optional[Dict]:
    """Transform strict validation results for the frontend."""
    if not sv:
        return None

    # Group checks by category
    categories: Dict[str, List[Dict]] = {}
    for check in sv.get("checks", []):
        cat = check["category"]
        if cat not in categories:
            categories[cat] = []
        categories[cat].append(check)

    grouped = []
    for cat_key in _SV_CATEGORY_ORDER:
        if cat_key in categories:
            grouped.append({
                "key": cat_key,
                "label": _SV_CATEGORY_LABELS.get(cat_key, cat_key),
                "checks": categories[cat_key],
            })
    # Any categories not in the display order
    for cat_key, checks in categories.items():
        if cat_key not in _SV_CATEGORY_ORDER:
            grouped.append({
                "key": cat_key,
                "label": _SV_CATEGORY_LABELS.get(cat_key, cat_key),
                "checks": checks,
            })

    return {
        "categories": grouped,
        "pass_count": sv["pass_count"],
        "fail_count": sv["fail_count"],
        "warn_count": sv["warn_count"],
        "total_count": sv["total_count"],
        "summary": sv["summary"],
        "has_structural_errors": sv["has_structural_errors"],
    }


def _build_spec_comparison(strict: Optional[Dict], legacy: Optional[Dict]) -> Optional[Dict]:
    """Compare strict (RFC 9989) and legacy (RFC 7489) validation results.

    Returns the delta: which issues are RFC 9989-only, which are in both,
    and summary stats for the toggle UI.
    """
    if not strict or not legacy:
        return None

    strict_checks = strict.get("checks", [])
    legacy_checks = legacy.get("checks", [])

    # Build sets of failure/warn codes for comparison
    strict_fails = {c["code"] + ":" + c["message"][:60] for c in strict_checks if c["status"] == "fail"}
    legacy_fails = {c["code"] + ":" + c["message"][:60] for c in legacy_checks if c["status"] == "fail"}
    strict_warns = {c["code"] + ":" + c["message"][:60] for c in strict_checks if c["status"] == "warn"}
    legacy_warns = {c["code"] + ":" + c["message"][:60] for c in legacy_checks if c["status"] == "warn"}

    strict_issues = strict_fails | strict_warns
    legacy_issues = legacy_fails | legacy_warns

    dmarcbis_only = strict_issues - legacy_issues

    # Build human-readable list of RFC 9989-only findings
    dmarcbis_only_items = []
    for c in strict_checks:
        key = c["code"] + ":" + c["message"][:60]
        if key in dmarcbis_only and c["status"] in ("fail", "warn"):
            dmarcbis_only_items.append({
                "code": c["code"],
                "message": c["message"],
                "status": c["status"],
            })

    # Determine if legacy passes but strict fails
    legacy_passes = legacy.get("fail_count", 0) == 0
    strict_fails_count = strict.get("fail_count", 0)
    # Named for what it means: the record only passes because the receiver is
    # still on the obsolete RFC 7489.
    legacy_only_pass = legacy_passes and strict_fails_count > 0

    return {
        "dmarcbis_only_count": len(dmarcbis_only_items),
        "dmarcbis_only_items": dmarcbis_only_items,
        "legacy_only_pass": legacy_only_pass,
    }


# ============================================================
# Attack Surface View
# ============================================================

def _build_attack_surface(raw: Dict, record: Optional[str], is_no_mail: bool = False,
                          usable: bool = True,
                          direct_policy: Optional[str] = None) -> Optional[Dict]:
    """Build the 4-vector email spoofing attack surface analysis.

    usable is False when the DMARC card fails, meaning there is no record a
    receiver can act on. Only then does the overall grade go red.

    direct_policy is the policy an inherited subdomain actually gets. The
    record is then the organizational domain's, and its p= is not what
    applies to the audited name: mail.github.com inherits sp=reject from a
    github.com record whose p= is quarantine, and Direct Domain Spoofing
    read "Spoofed mail goes to spam". The subdomain and non-existent vectors
    still read the record, because names under the audited one inherit from
    the same record.
    """
    if not record:
        return None

    # Parse tags
    tags: Dict[str, str] = {}
    for part in record.split(";"):
        part = part.strip()
        if "=" in part:
            k, _, v = part.partition("=")
            tags.setdefault(k.strip().lower(), v.strip())

    policy = tags.get("p", "").lower()
    # Policy words are case-insensitive (RFC 9989 section 4.8 writes them as
    # plain ABNF literals), so sp=Reject is sp=reject (#357).
    sp = (tags.get("sp") or "").lower() or None
    np_val = (tags.get("np") or "").lower() or None
    rua = tags.get("rua")
    domain = raw.get("domain") or ""
    _testing = tags.get("t", "").lower() == "y"

    pct_raw = tags.get("pct")
    try:
        pct = int(pct_raw) if pct_raw not in (None, "") else 100
    except ValueError:
        pct = 100

    vectors = []
    record_policy = policy
    if direct_policy:
        policy = direct_policy.lower()
    elif raw.get("policy_recovery_applied"):
        # An invalid p, sp or np beside a valid rua: receivers treat the
        # whole record as p=none (RFC 9989 section 4.10.1), for the domain
        # and for every name under it (#351).
        policy, sp, np_val = "none", None, None

    # ── Vector 1: Direct Domain Spoofing ────────────────────
    # pct= scopes what fraction of failing mail the policy is even applied
    # to (RFC 7489 §6.3), so a policy is only fully enforcing at pct=100.
    if policy == "reject" and pct >= 100:
        v1 = {
            "name": "Direct Domain Spoofing",
            "status": "protected",
            "color": "green",
            "summary": "Mail failing authentication is blocked.",
            "detail": f"An attacker attempting to send as user@{domain} would have their message rejected by receiving mail servers.",
        }
    elif policy == "reject" and pct > 0:
        v1 = {
            "name": "Direct Domain Spoofing",
            "status": "partial",
            "color": "amber",
            "summary": f"Only {pct}% of failing mail is rejected (pct={pct}).",
            # Not "delivered as if p=none". RFC 7489 section 6.6.4 sends the
            # unselected fraction of a reject policy to quarantine, so the
            # attacker lands in spam rather than the inbox, and the old
            # "{100-pct}% chance their spoofed message" gets no treatment
            # overstated the exposure it was describing.
            "detail": f"pct={pct} means RFC 7489 receivers apply p=reject to {pct}% of messages that fail authentication and quarantine the rest (RFC 7489 section 6.6.4), so roughly {100 - pct}% of spoofed mail reaches the spam folder instead of being rejected outright. RFC 9989 receivers ignore pct" + ("." if _testing else " and reject all of it."),
        }
    elif policy == "reject" and pct <= 0:
        # Every receiver population acts on every failing message here: RFC 7489
        # treats mail not subject to reject as though p=quarantine applies
        # (section 6.6.4), and RFC 9989 ignores pct and rejects in full. Scoring
        # this "exposed" told the reader spoofed mail lands in the inbox, which
        # is the one outcome that cannot happen under either reading.
        v1 = {
            "name": "Direct Domain Spoofing",
            "status": "partial",
            "color": "amber",
            "summary": "pct=0 degrades reject to quarantine on RFC 7489 receivers.",
            "detail": f"pct=0 means RFC 7489 receivers apply p=reject to none of the failing mail and treat all of it as p=quarantine instead (RFC 7489 section 6.6.4), so spoofed mail sent as user@{domain} reaches the spam folder rather than being rejected. RFC 9989 receivers ignore pct" + ("." if _testing else " and reject all of it. Removing pct closes the gap."),
        }
    elif policy == "quarantine" and pct >= 100:
        v1 = {
            "name": "Direct Domain Spoofing",
            "status": "partial",
            "color": "amber",
            "summary": "Spoofed mail goes to spam but still reaches recipients.",
            "detail": "Spoofed messages land in spam/junk folders. Recipients may still see and interact with them.",
        }
    elif policy == "quarantine" and pct > 0:
        v1 = {
            "name": "Direct Domain Spoofing",
            "status": "partial",
            "color": "amber",
            "summary": f"Only {pct}% of failing mail is quarantined (pct={pct}).",
            "detail": f"pct={pct} means receivers apply p=quarantine to only {pct}% of messages that fail authentication; the rest get the next weaker treatment.",
        }
    else:
        exposure_note = ""
        if policy in ("reject", "quarantine") and pct <= 0:
            exposure_note = f" pct=0 means the p={policy} policy is applied to none of the failing messages."
        v1 = {
            "name": "Direct Domain Spoofing",
            "status": "exposed",
            "color": "red",
            "summary": f"No DMARC action is requested for failing mail (p={policy or 'none'}).{exposure_note}",
            "detail": f"An attacker could send an email appearing to be from ceo@{domain} to your employees requesting a wire transfer. No DMARC action is requested, so each receiver applies only its own filtering to mail that fails.",
        }
    vectors.append(v1)
    policy = "none" if (raw.get("policy_recovery_applied") and not direct_policy) else record_policy

    # pct=0 applies to whichever policy a receiver picks, sp and np included
    # (RFC 7489 section 6.6.4): reject is treated as quarantine and quarantine
    # as none. london.gov.uk (p=quarantine; pct=0) read "partly protected" for
    # its subdomain routes while nothing was actually applied.
    def _at_pct(pol):
        if pct > 0:
            return pol
        return {"reject": "quarantine", "quarantine": "none"}.get(pol, pol)

    # ── Vector 2: Subdomain Spoofing ────────────────────────
    effective_sp = _at_pct(sp if sp else policy)
    if effective_sp == "reject":
        v2 = {
            "name": "Subdomain Spoofing",
            "status": "protected",
            "color": "green",
            "summary": f"Subdomains {'use' if sp else 'inherit'} reject policy.",
            "detail": f"Spoofed mail from subdomains like mail.{domain} is blocked.",
        }
    elif effective_sp == "quarantine":
        v2 = {
            "name": "Subdomain Spoofing",
            "status": "partial",
            "color": "amber",
            "summary": "Subdomain spoofed mail goes to spam.",
            "detail": f"An attacker sending from support@helpdesk.{domain} would land in spam.",
        }
    else:
        gap_note = ""
        if sp == "none" and policy in ("reject", "quarantine"):
            gap_note = (
                " Your root domain is protected but subdomains are not, so mail "
                f"claiming to be from a subdomain of {domain} receives no policy at all, "
                "so each receiver applies only its own filtering."
            )
        v2 = {
            "name": "Subdomain Spoofing",
            "status": "exposed",
            "color": "red",
            "summary": f"Subdomains have no enforcement.{gap_note}",
            "detail": f"An attacker could send from support@helpdesk.{domain} to your customers requesting password resets. The subdomain looks legitimate but has no protection.",
        }
    vectors.append(v2)

    # ── Vector 3: Non-Existent Subdomain Spoofing ───────────
    np_effective = _at_pct(np_val if np_val else (sp if sp else policy))
    np_fallback = np_val is None
    if np_effective == "reject":
        # Protected however the reject was reached. RFC 9989 section 4.7 makes
        # np OPTIONAL: an absent np falls to sp, then p, so a p=reject domain
        # already rejects invented subdomains. Stating it explicitly is a
        # suggestion, not a gap, so it rides in the detail line.
        if np_fallback:
            _from = "sp=" if sp else "p="
            summary3 = f"Non-existent subdomains inherit reject from {_from}."
            detail3 = (
                f"Invented subdomains like secure-login.{domain} are blocked. "
                f"np= is not set, so {_from}reject applies; np=reject would state it explicitly."
            )
        else:
            summary3 = "Non-existent subdomains reject."
            detail3 = f"Invented subdomains like secure-login.{domain} are blocked."
        v3 = {
            "name": "Non-Existent Subdomain Spoofing",
            "status": "protected",
            "color": "green",
            "summary": summary3,
            "detail": detail3,
        }
    elif np_effective == "quarantine":
        v3 = {
            "name": "Non-Existent Subdomain Spoofing",
            "status": "partial",
            "color": "amber",
            "summary": "Non-existent subdomain spoofed mail goes to spam.",
            "detail": f"An attacker inventing secure-portal.{domain} would land in spam.",
        }
    else:
        v3 = {
            "name": "Non-Existent Subdomain Spoofing",
            "status": "exposed",
            "color": "red",
            "summary": "Invented subdomains are unprotected.",
            "detail": f"A subdomain that was never created, such as secure-portal.{domain}, has no record of its own, so mail claiming to come from it is judged by the policy it inherits. Here that policy is not enforcing. RFC 9091 added the np tag for exactly this case.",
        }
    vectors.append(v3)

    # ── Vector 4: Reporting Intelligence Leakage ────────────
    if raw.get("rua_usable") is False or (rua and not _rua_has_mailbox(rua)):
        # rua with no mailbox in it ("rua=mailto:") is no reporting (#361).
        rua = None
    report_dests = raw.get("report_destinations") or []
    has_unauthorized = any(d.get("authorized") is False for d in report_dests)

    if not rua and is_no_mail:
        v4 = {
            "name": "Reporting Intelligence",
            "status": "protected",
            "color": "green",
            "summary": "Not applicable (non-mail domain).",
            "detail": "This domain does not send or receive email, so there is no legitimate mail to monitor. Aggregate reporting (rua) is optional.",
        }
    elif not rua:
        v4 = {
            "name": "Reporting Intelligence",
            "status": "partial",
            "color": "amber",
            "summary": "No reporting configured, so you cannot see who sends as this domain.",
            "detail": "Without an rua= address, receivers send no aggregate reports, so you cannot see which servers send as your domain or whether they pass authentication.",
        }
    elif raw.get("report_auth_indeterminate") or (
            raw.get("report_destinations") is None and not raw.get("record")):
        # Not "protected". An inherited record whose destinations were not
        # checked is not verified either (#454). Nothing verified these destinations, and the green
        # card said "Reports go to authorized destinations" on the strength
        # of a check that never ran.
        v4 = {
            "name": "Reporting Intelligence",
            "status": "partial",
            "color": "amber",
            "summary": "Report destinations were not verified by this audit.",
            "detail": "The check of whether each rua destination has authorized this domain to send it reports did not finish, so this audit cannot say where the reports are going. Re-run the audit to complete it.",
        }
    elif has_unauthorized:
        v4 = {
            "name": "Reporting Intelligence",
            # Amber, like the card (2026-10-25) and like a record with no
            # rua at all: a misdirected report address is not worse than none.
            "status": "partial",
            "color": "amber",
            "summary": "Reports to an unauthorized destination are dropped.",
            "detail": "At least one rua destination has not published the _report._dmarc record that authorizes your domain. Receivers do not send reports to it, so those reports never arrive.",
        }
    else:
        v4 = {
            "name": "Reporting Intelligence",
            "status": "protected",
            "color": "green",
            "summary": "Reports go to authorized destinations.",
            "detail": "Aggregate reports are sent to verified destinations.",
        }
    vectors.append(v4)

    # ── Overall Score ───────────────────────────────────────
    exposed = [v for v in vectors if v["status"] == "exposed"]
    partial = [v for v in vectors if v["status"] == "partial"]

    # Red is for no usable record. With a published record the card's own
    # pill is amber at worst for these exposures (p=none, sp=none) and the
    # Spoofing Protection tile reads amber, so the block tops out at moderate
    # and its summary names what is exposed.
    # One sentence per exposed route, in the visitor's terms. "Spoofed
    # through reporting intelligence" was false: an unauthorized report
    # destination loses reports, it opens no route for forged mail.
    _route_sentence = {
        "Direct Domain Spoofing": "Mail sent as your exact domain is not blocked.",
        "Subdomain Spoofing": "Mail from your subdomains is not blocked.",
        "Non-Existent Subdomain Spoofing": "Mail from made-up subdomains is not blocked.",
        "Reporting Intelligence": "Some of your DMARC reports are not delivered.",
    }
    _exposed_summary = " ".join(_route_sentence.get(v["name"], f"{v['name']} is exposed.")
                                for v in exposed)
    if _testing:
        # t=y (RFC 9989 section 4.7) asks receivers for one level below the
        # published policy: reject becomes quarantine, quarantine becomes
        # none. A vector read as closed by the policy text is at most partly
        # closed, the same drop the tile and the headline apply (#358).
        _t_note = (" t=y is set, so receivers on RFC 9989 apply one level less than "
                   "this policy: quarantine instead of reject, nothing instead of "
                   "quarantine.")
        for v in vectors:
            if v["name"] == "Reporting Intelligence":
                continue
            if v["status"] == "protected":
                v.update(status="partial", color="amber",
                         summary="Test mode (t=y) lowers this policy by one level.")
            v["detail"] = (v.get("detail") or "") + _t_note
        exposed = [v for v in vectors if v["status"] == "exposed"]
        partial = [v for v in vectors if v["status"] == "partial"]
    if not usable and not exposed:
        # The card fails on a record receivers may discard, and every vector
        # above was read from its policy text. "Low Risk" under "receivers
        # ignore it" was the contradiction in #350 and #362.
        overall = {"level": "high", "label": "High Risk", "color": "red",
                   "summary": ("The DMARC record has an error, so receivers may not "
                               "apply the policy read below.")}
    elif exposed and usable:
        overall = {"level": "moderate", "label": "Moderate Risk", "color": "amber",
                   "summary": _exposed_summary}
    elif len(exposed) >= 2:
        overall = {"level": "critical", "label": "Critical Risk", "color": "red",
                   "summary": _exposed_summary}
    elif len(exposed) == 1:
        overall = {"level": "high", "label": "High Risk", "color": "red",
                   "summary": _exposed_summary}
    elif partial and has_unauthorized and all(
            v["name"] == "Reporting Intelligence" for v in partial):
        # Every spoofing route is closed; the one amber item is report delivery.
        overall = {"level": "moderate", "label": "Moderate Risk", "color": "amber",
                   "summary": _route_sentence["Reporting Intelligence"]}
    elif partial:
        overall = {"level": "moderate", "label": "Moderate Risk", "color": "amber",
                   "summary": "Some routes are only partly covered."}
    else:
        overall = {"level": "low", "label": "Low Risk", "color": "green",
                   "summary": "This domain has strong email spoofing defenses."}

    # Attacker perspective. Only a spoofing vector is a path to spoofing: a
    # report that is not delivered (or no rua at all, which used to print the
    # unauthorized-destination sentence here) opens no route for forged mail,
    # and the Reporting Intelligence vector already says what is wrong.
    _spoof_exposed = [v for v in exposed if v["name"] != "Reporting Intelligence"]
    _spoof_partial = [v for v in partial if v["name"] != "Reporting Intelligence"]
    weakest = (_spoof_exposed[0] if _spoof_exposed
               else (_spoof_partial[0] if _spoof_partial else None))
    attacker_path = ""
    if weakest:
        if weakest["name"] == "Direct Domain Spoofing":
            if direct_policy:
                attacker_path = (f"The easiest path to spoofing this domain is direct: mail sent as "
                                 f"user@{domain} is not blocked, because the policy it inherits is "
                                 f"{direct_policy.lower()}.")
            else:
                attacker_path = f"The easiest path to spoofing this domain is direct: mail sent as user@{domain} is not blocked, because the policy is p={policy}."
        elif weakest["name"] == "Subdomain Spoofing":
            attacker_path = f"The easiest path to spoofing this domain is through a subdomain such as mail.{domain}, because the subdomain policy is weaker than the root."
        elif weakest["name"] == "Non-Existent Subdomain Spoofing":
            attacker_path = f"The easiest path to spoofing this domain is an invented subdomain such as secure-login.{domain}, because there is no np policy."

    return {
        "overall": overall,
        "vectors": vectors,
        "attacker_path": attacker_path,
    }


# ============================================================
# DMARC Record Breakdown (tag-by-tag decoder)
# ============================================================

_TAG_ORDER = ["v", "p", "sp", "np", "adkim", "aspf", "fo", "rua", "ruf", "pct", "rf", "ri", "psd", "t"]


def _explain_policy_value(value: str) -> str:
    """Shared explanation for p=, sp=, np= policy values."""
    return {
        "reject": (
            "Strongest enforcement. Direct spoofing of this domain is blocked at receivers "
            "that apply DMARC."
        ),
        "quarantine": (
            "Mail that fails authentication is sent to spam. One step below full protection. "
            "Spoofed mail still reaches recipients, just in their junk folder."
        ),
        "none": (
            "Monitoring only. p=none requests no "
            "action, so each receiver applies only its own filtering to mail that fails. It "
            "is the right first step for collecting aggregate reports; the goal is to "
            "progress to p=quarantine and then p=reject once every legitimate sender aligns."
        ),
    }.get(value, f"Unknown policy value '{value}'.")


def _build_dmarc_tag_breakdown(record: str, raw: Dict) -> Optional[List[Dict]]:
    """Parse every tag in a DMARC record and return a structured breakdown.

    Each entry:
      tag, value, is_default, is_absent, label, explanation, dmarcbis, warnings
    """
    if not record:
        return None

    # Parse present tags
    tags: Dict[str, str] = {}
    for part in record.split(";"):
        part = part.strip()
        if "=" in part:
            k, _, v = part.partition("=")
            tags.setdefault(k.strip().lower(), v.strip())

    policy = tags.get("p", "").lower()
    breakdown: List[Dict] = []

    # Determine which tags to show
    shown_tags = list(_TAG_ORDER)
    for tag_name in tags:
        if tag_name not in shown_tags:
            shown_tags.append(tag_name)

    for tag_name in shown_tags:
        present = tag_name in tags
        value = tags.get(tag_name, "")

        entry = _build_tag_entry(tag_name, value, present, tags, policy,
                                 domain=raw.get("domain", ""))
        if entry:
            breakdown.append(entry)

    return breakdown


def _build_tag_entry(tag: str, value: str, present: bool, tags: Dict, policy: str,
                     domain: str = "") -> Optional[Dict]:
    """Build a single tag entry with explanation, warnings, and RFC 9989 notes."""
    _dom = domain

    # ── v= ──────────────────────────────────────────────────
    if tag == "v":
        if not present:
            return None
        return _entry(tag, value, False, False, "Version",
                      "Valid DMARC version identifier. Required as the first tag.",
                      "current",
                      dmarcbis_note=(
                          "Both RFC 7489 and RFC 9989 require v=DMARC1 to be the first tag. A "
                          "record with it anywhere else is not a DMARC record."
                      ))

    # ── p= ──────────────────────────────────────────────────
    if tag == "p":
        if not present:
            return None
        e = _entry(tag, value, False, False, "Policy",
                   _explain_policy_value(value), "current",
                   dmarcbis_note=(
                       "RFC 9989 clarifies policy semantics and removes ambiguities in how receivers "
                       "interpret these values. The biggest change is replacing pct with the binary t=y "
                       "test mode for safer policy rollout."
                   ))
        if value == "none":
            e["warnings"].append({
                "level": "warning",
                "text": "Monitoring only. No enforcement is applied to messages that fail authentication.",
            })
        return e

    # ── sp= ─────────────────────────────────────────────────
    if tag == "sp":
        note = (
            "RFC 9989 clarifies inheritance. sp covers subdomains that have no DMARC record of "
            "their own; np, imported from RFC 9091, lets non-existent subdomains carry a stricter "
            "policy than real ones."
        )
        if present:
            e = _entry(tag, value, False, False, "Subdomain Policy",
                       f"Subdomain policy {value}. Applies to mail from subdomains of this "
                       f"domain that have no DMARC record of their own.",
                       "current", dmarcbis_note=note)
            if value == "none" and policy in ("reject", "quarantine"):
                e["warnings"].append({
                    "level": "warning",
                    "text": (
                        "Your subdomains have weaker enforcement than your root domain, so "
                        f"mail claiming to be from mail.{_dom} receives no policy at all, so "
                        "each receiver applies only its own filtering."
                    ),
                })
            return e
        else:
            p_val = tags.get("p", "none")
            return _entry(tag, None, False, True, "Subdomain Policy",
                          f"Subdomains inherit the root policy (p={p_val}). "
                          f"Setting sp= explicitly makes the record say what it means, so a "
                          f"later change to p= cannot loosen subdomains by accident.",
                          "current", dmarcbis_note=note)

    # ── np= (RFC 9989) ─────────────────────────────────────
    if tag == "np":
        note = (
            "RFC 9989 brings np in from RFC 9091. Under RFC 7489 a subdomain that does not exist "
            "inherited sp, or p when sp was absent, so it could not be set separately. np lets you "
            "hold sp=none while a real subdomain is still being aligned and reject mail from names "
            "that were never created at the same time."
        )
        if present:
            e = _entry(tag, value, False, False, "Non-Existent Subdomain Policy",
                       _explain_policy_value(value), "imported", dmarcbis_note=note)
            if value == "none" and policy == "reject":
                e["warnings"].append({
                    "level": "warning",
                    "text": (
                        "Critical gap. Non-existent subdomains have no enforcement while your root "
                        f"domain rejects. Mail from an invented name like secure-login.{_dom} "
                        "receives no policy at all, so each receiver applies only its own filtering."
                    ),
                })
            return e
        else:
            sp_val = tags.get("sp")
            p_val = tags.get("p", "none")
            resolved = sp_val if sp_val else p_val
            resolved_via = "sp" if sp_val else "p"
            e = _entry(tag, None, False, True, "Non-Existent Subdomain Policy",
                       f"No non-existent subdomain policy. Falls back to sp= (if set), then p=. "
                       f"Current effective policy for non-existent subdomains: {resolved_via}={resolved}.",
                       "imported", dmarcbis_note=note)
            chain = [{"tag": "np", "value": None, "active": False}]
            if sp_val:
                chain.append({"tag": "sp", "value": sp_val, "active": True})
                chain.append({"tag": "p", "value": p_val, "active": False})
            else:
                chain.append({"tag": "p", "value": p_val, "active": True})
            e["fallback_chain"] = chain
            if resolved != "reject":
                e["warnings"].append({
                    "level": "warning",
                    "text": (
                        f"Non-existent subdomains such as secure-login.{_dom} currently "
                        f"fall to {resolved_via}={resolved}, so mail from an invented name is "
                        f"not rejected. Consider adding np=reject."
                    ),
                })
            return e

    # ── adkim= ──────────────────────────────────────────────
    if tag == "adkim":
        note = (
            "RFC 9989 clarifies alignment edge cases, especially around subdomains and how "
            "organizational domain is determined (now via tree walk instead of PSL)."
        )
        if present:
            explanation = {
                "r": (
                    "Relaxed. Subdomains of the DKIM signing domain satisfy alignment. "
                    "mail.example.com aligns with example.com."
                ),
                "s": (
                    "Strict. The DKIM d= domain must exactly match the From domain. "
                    "Mail signed as a subdomain (d=mail.example.com) does not align."
                ),
            }.get(value, f"Unknown DKIM alignment value '{value}'.")
            e = _entry(tag, value, False, False, "DKIM Alignment Mode",
                       explanation, "current", dmarcbis_note=note)
        else:
            e = _entry(tag, "r", True, True, "DKIM Alignment Mode",
                       "Defaults to relaxed (r). Subdomain alignment is permitted.",
                       "current", dmarcbis_note=note)
            value = "r"
        return e

    # ── aspf= ───────────────────────────────────────────────
    if tag == "aspf":
        note = (
            "RFC 9989 explicitly states that DMARC evaluates SPF against the MAIL FROM identity "
            "only, not HELO. RFC 7489 let receivers fall back to HELO when MAIL FROM was empty."
        )
        if present:
            explanation = {
                "r": "Relaxed. Subdomains of the SPF-authenticated domain satisfy alignment.",
                "s": "Strict. The MAIL FROM domain must exactly match the From domain.",
            }.get(value, f"Unknown SPF alignment value '{value}'.")
            e = _entry(tag, value, False, False, "SPF Alignment Mode",
                       explanation, "current", dmarcbis_note=note)
        else:
            e = _entry(tag, "r", True, True, "SPF Alignment Mode",
                       "Defaults to relaxed (r).",
                       "current", dmarcbis_note=note)
            value = "r"
        return e

    # ── fo= ─────────────────────────────────────────────────
    if tag == "fo":
        note = (
            "The fo tag is defined in RFC 9989 section 4.7, but the reports it "
            "governs are specified in RFC 9991. Most large receivers, Google and "
            "Microsoft among them, do not send failure reports at all."
        )
        if present:
            explanation = {
                "0": (
                    "Reports only when both SPF and DKIM fail. You miss most failures. "
                    "Set fo=1 for broader visibility."
                ) if tags.get("ruf") else (
                    "Reports only when both SPF and DKIM fail. This has no effect: "
                    "RFC 9989 section 4.7 requires a ruf= tag for fo to do anything, "
                    "and this record does not set one."
                ),
                "1": "Reports when either mechanism fails. Recommended.",
                "d": "Reports on DKIM failure regardless of alignment.",
                "s": "Reports on SPF failure regardless of alignment.",
            }.get(value, f"Failure reporting option: {value}.")
            return _entry(tag, value, False, False, "Failure Reporting Options",
                          explanation, "current", dmarcbis_note=note)
        else:
            return _entry(tag, "0", True, True, "Failure Reporting Options",
                          "Defaults to fo=0. Reports only on complete failure of both mechanisms.",
                          "current", dmarcbis_note=note)

    # ── rua= ────────────────────────────────────────────────
    if tag == "rua":
        note = (
            "Reporting moved into its own documents: RFC 9990 for aggregate reports and RFC 9991 "
            "for failure reports. The size suffix on a URI (such as !10m) was removed (RFC 9989 "
            "Appendix C.4). URI syntax is otherwise unchanged."
        )
        if present:
            base = (
                f"Aggregate reports are sent to {value}. These show which sources send mail "
                f"as your domain and whether they pass or fail authentication."
            )
            if policy == "reject":
                base += (
                    " These reports are how you find legitimate senders failing authentication "
                    "before their mail is rejected."
                )
            elif policy == "quarantine":
                base += (
                    " These show what's landing in spam. Check if legitimate senders are affected."
                )
            elif policy == "none":
                base += " Review before moving to enforcement."
            return _entry(tag, value, False, False, "Aggregate Report Recipients",
                          base, "current", dmarcbis_note=note)
        else:
            if policy == "reject":
                msg = (
                    "No reporting. If a legitimate sender starts failing, its mail bounces "
                    "and you will not see which sender or why."
                )
            elif policy == "quarantine":
                msg = "No reporting. Failing mail goes to spam and you cannot see what's affected."
            else:
                msg = "No enforcement and no reporting."
            # The explanation is the warning; appending it again printed the
            # same sentence twice in one row.
            return _entry(tag, None, False, True, "Aggregate Report Recipients",
                          msg, "current", dmarcbis_note=note)

    # ── ruf= ────────────────────────────────────────────────
    if tag == "ruf":
        note = (
            "Failure reporting is now defined in its own document, RFC 9991."
        )
        if present:
            return _entry(tag, value, False, False, "Forensic Report Recipients",
                          f"Failure reports sent to {value}. Most providers including Google and "
                          f"Microsoft do not send failure reports due to PII concerns.",
                          "current", dmarcbis_note=note)
        else:
            return _entry(tag, None, False, True, "Forensic Report Recipients",
                          "No failure reporting. Common since most providers don't send them. "
                          "Aggregate reports provide sufficient visibility.",
                          "current", dmarcbis_note=note)

    # ── pct= (deprecated) ──────────────────────────────────
    if tag == "pct":
        if present:
            e = _entry(tag, value, False, False, "Percentage",
                       f"Policy applies to {value}% of failing messages. "
                       "RFC 9989 removes the pct tag. Only values of 0 and 100 were reliably "
                       "honored. RFC 9989 replaces this with t=y/t=n for predictable testing. "
                       "Receivers that have not moved off RFC 7489 still honor pct, but RFC 9989 "
                       "receivers ignore it. To migrate: "
                       "use t=y for testing or remove pct for full enforcement.",
                       "deprecated")
            # No appended warning: the explanation already says it is removed
            # and what to use instead.
            return e
        else:
            # Absent like rf and ri: no value, no badge. RFC 9989 has no pct
            # default because it has no pct tag, so "100 (default)" beside a
            # removed badge showed a value the record does not contain.
            return _entry(tag, None, False, True, "Percentage",
                          "Not in this record. RFC 9989 removed the tag.", "")

    # ── rf= (deprecated) ───────────────────────────────────
    if tag == "rf":
        if present:
            e = _entry(tag, value, False, False, "Report Format",
                       "Only afrf was ever implemented. Removed in RFC 9989. Safe to remove.",
                       "deprecated")
            return e
        else:
            # Absent like sp, np, ruf and t: no value, no badge. Printing the
            # old RFC 7489 default with a badge sent readers looking for a
            # tag the record does not contain.
            return _entry(tag, None, False, True, "Report Format",
                          "Not in this record. RFC 9989 removed the tag.", "")

    # ── ri= (deprecated) ───────────────────────────────────
    if tag == "ri":
        if present:
            suffix = f" ({int(value)//3600}h)" if value.isdigit() else ""
            e = _entry(tag, value, False, False, "Report Interval",
                       f"Requested interval: {value} seconds{suffix}. "
                       "Report intervals were rarely respected. RFC 9990 describes daily or more frequent "
                       "reports and gives the Domain Owner no way to request an interval. "
                       "Safe to remove.",
                       "deprecated")
            return e
        else:
            return _entry(tag, None, False, True, "Report Interval",
                          "Not in this record. RFC 9989 removed the tag.", "")

    # ── psd= (RFC 9989) ────────────────────────────────────
    if tag == "psd":
        note = (
            "New in RFC 9989. It replaces the Public Suffix List, a file maintained outside "
            "DNS, for finding the organizational domain."
        )
        if present:
            explanation = {
                "y": (
                    "This domain declares itself a Public Suffix Domain (like .com or .co.uk). "
                    "Subdomains with no record of their own still get this policy, but each "
                    "name one label below becomes its own organizational domain (RFC 9989 "
                    "section 4.10.2). Relaxed alignment between a subdomain and this domain, "
                    "or between two subdomains, then stops working, so your own mail can "
                    "fail DMARC. If this domain is not a public suffix, remove psd=y."
                ),
                "n": (
                    "Not a Public Suffix. Subdomains inherit policy normally. "
                    "This is the correct value for most domains."
                ),
                "u": (
                    "Undeclared, the RFC 9989 default and the right value for almost every "
                    "domain. Receivers determine the organizational domain with the tree walk. "
                    "Declare psd=y only if this domain really is a public suffix."
                ),
            }.get(value, f"Unknown psd value '{value}'.")
            e = _entry(tag, value, False, False, "Public Suffix Domain", explanation, "new",
                       dmarcbis_note=note)
            if value == "y":
                e["warnings"].append({
                    "level": "warning",
                    "text": (
                        "If this domain is not actually a public suffix, this misconfiguration "
                        "disrupts policy inheritance for all subdomains."
                    ),
                })
            return e
        else:
            return _entry(tag, "u", True, True, "Public Suffix Domain",
                          "Not declared, which is the RFC 9989 default ('u') and correct for "
                          "almost every domain. Receivers determine the organizational domain "
                          "with the tree walk. "
                          "Publish psd= only if this domain is a public suffix.",
                          "new", dmarcbis_note=note)

    # ── t= (RFC 9989) ──────────────────────────────────────
    if tag == "t":
        note = (
            "New in RFC 9989, replacing pct. Under RFC 7489, pct=50 meant 'apply to 50% of "
            "failing mail', but receivers implemented it inconsistently. Only pct=0 and "
            "pct=100 were reliable. t=y asks receivers to apply one level below the published "
            "policy. t=n, or no t tag, applies it in full."
        )
        if present:
            if value == "y":
                explanation = (
                    "Test mode is on. Receivers apply one level below the published policy. "
                    "p=reject becomes p=quarantine. p=quarantine becomes p=none. "
                    "This also drops sp= and np= one level. Test mode is useful "
                    "during migration but should be temporary."
                )
                e = _entry(tag, value, False, False, "Testing Mode", explanation, "new",
                           dmarcbis_note=note)
                if policy == "none":
                    e["warnings"].append({
                        "level": "info",
                        "text": "t=y on p=none has no effect. p=none cannot drop further. Remove t=y.",
                    })
                return e
            else:
                return _entry(tag, value, False, False, "Testing Mode",
                              "Normal enforcement. Policies applied as published.",
                              "new", dmarcbis_note=note)
        else:
            return _entry(tag, None, False, True, "Testing Mode",
                          "Normal enforcement. Policies applied as published.",
                          "new", dmarcbis_note=note)

    # ── Unknown tag ─────────────────────────────────────────
    if present:
        e = _entry(tag, value, False, False, f"Unknown Tag ({tag})",
                   "This tag is not defined in RFC 7489 or RFC 9989. It may be ignored by receivers.",
                   "current")
        e["warnings"].append({
            "level": "warning",
            "text": f"Unrecognized tag '{tag}' may be ignored by mail receivers.",
        })
        return e

    return None


def _entry(tag: str, value, is_default: bool, is_absent: bool,
           label: str, explanation: str, dmarcbis: str,
           dmarcbis_note: Optional[str] = None) -> Dict:
    """Helper to build a tag breakdown entry."""
    entry = {
        "tag": tag,
        "value": value,
        "is_default": is_default,
        "is_absent": is_absent,
        "label": label,
        "explanation": explanation,
        "dmarcbis": dmarcbis,
        "warnings": [],
    }
    if dmarcbis_note:
        entry["dmarcbis_note"] = dmarcbis_note
    return entry


# ============================================================
# Dangerous Combination Detection (Prompt 2)
# ============================================================

def _rua_has_mailbox(rua: Optional[str]) -> bool:
    """True when rua names at least one mailbox receivers can send to: a
    mailto: URI with an address (RFC 9989 section 4.7). rua=mailto:, a bare
    address and an https URI receive no aggregate report."""
    return any(re.match(r"(?i)mailto:[^@\s]+@[^@\s!]+\.[^@\s!]+", u.strip())
               for u in (rua or "").split(","))


def _detect_dangerous_combinations(tags: Dict[str, str], policy: str, is_no_mail: bool = False,
                                   domain: str = "") -> List[Dict]:
    """Check for dangerous tag combinations. Returns a list of warnings
    with level ("critical" or "advisory"), title, and text."""
    warnings: List[Dict] = []
    _dom = domain
    sp = tags.get("sp")
    np_val = tags.get("np")
    np_present = "np" in tags
    t_val = tags.get("t")
    psd = tags.get("psd")
    fo = tags.get("fo", "0")
    rua = tags.get("rua")
    ruf = tags.get("ruf")
    deprecated_present = [t for t in RFC9989_RETIRED_TAGS if t in tags]

    # Resolve np fallback
    np_resolved = np_val if np_present else (sp if sp else policy)
    np_resolved_via = "np" if np_present else ("sp" if sp else "p")

    # ── RED: Critical ───────────────────────────────────────

    # 0. Missing p= but rua= present. RFC 9989 section 4.10.1 and RFC 7489
    # section 6.6.3 both treat the record as p=none: it works, so this is
    # advisory, not a red Misconfigured badge on a working record.
    if not tags.get("p") and rua:
        warnings.append({
            "level": "advisory",
            "title": "Missing p= tag",
            "text": "This record has no p= tag. Because it has a report address, receiving mail servers treat it as p=none. Add p= so the record states its policy.",
            "tags": ["p"],
        })

    # 1. Any policy + no rua (skipped on no-mail domains: no legitimate mail to monitor)
    if not rua and not is_no_mail:
        if policy == "reject":
            msg = (
                "No aggregate reporting configured. At p=reject, if a legitimate sender starts "
                "failing, its mail bounces and you will not see which sender or why. "
                "Add an rua= address."
            )
        elif policy == "quarantine":
            msg = (
                "No aggregate reporting configured. At p=quarantine, failing mail goes to spam "
                "and you cannot see what is being quarantined. Add an rua= address."
            )
        else:
            msg = (
                "No aggregate reporting configured. At p=none the record enforces nothing, and "
                "without rua it reports nothing, so it only satisfies the bulk-sender "
                "requirement. Add rua= to get the reports the policy exists for."
            )
        # rua is OPTIONAL (RFC 7489 section 6.3, RFC 9989 section 4.7). On an
        # enforcing policy its absence is a prominent amber warning, not a
        # failure: at critical it made the health verdict "misconfigured", so
        # proton.me (p=quarantine, no rua) read "Action needed" in red above
        # a readiness checklist that passed. p=none without rua is the same
        # case: a valid record the card grades amber. At critical it read
        # "Misconfigured: This record has critical issues" under that amber
        # card (intelligentsia.com), so it is advisory at every policy and the
        # health verdict gives it its own "Needs Attention" branch.
        warnings.append({"level": "advisory", "title": "No aggregate reporting", "text": msg, "tags": ["rua"]})

    # 2 and 3. sp or np weaker than an enforcing p. none is a gap (critical);
    # quarantine under reject is weaker enforcement (advisory). These used
    # to fire only at p=reject; sp=none, so p=quarantine; sp=none and
    # p=reject; sp=quarantine read "fully RFC 9989-compliant".
    _rank = {"none": 0, "quarantine": 1, "reject": 2}
    _root_action = {"reject": "rejects", "quarantine": "quarantines"}.get(policy)
    if _root_action and sp in _rank and _rank[sp] < _rank[policy]:
        if sp == "none":
            warnings.append({
                "level": "critical",
                "title": "Subdomain policy gap",
                "text": (
                    f"Subdomain policy gap. Your root domain {_root_action} spoofed mail but "
                    f"subdomains allow it through, so mail claiming to be from mail.{_dom} "
                    "receives no policy at all, so each receiver applies only its own filtering."
                ),
                "tags": ["sp", "p"],
            })
        else:
            warnings.append({
                "level": "advisory",
                "title": "Weaker subdomain policy",
                "text": (
                    f"sp={sp} gives subdomains a weaker policy than p={policy}, so spoofed "
                    f"mail from mail.{_dom} is {sp}d rather than {policy}ed."
                ),
                "tags": ["sp", "p"],
            })
    if _root_action and np_val in _rank and _rank[np_val] < _rank[policy]:
        if np_val == "none":
            warnings.append({
                "level": "critical",
                "title": "Non-existent subdomain gap",
                "text": (
                    "Non-existent subdomain gap. Invented subdomains like "
                    f"secure-login.{_dom} have no enforcement while your root domain {_root_action}."
                ),
                "tags": ["np", "p"],
            })
        else:
            warnings.append({
                "level": "advisory",
                "title": "Weaker non-existent subdomain policy",
                "text": (
                    f"np={np_val} gives invented subdomains like secure-login.{_dom} a weaker "
                    f"policy than p={policy}."
                ),
                "tags": ["np", "p"],
            })

    # 4. np missing + sp=none + enforcing p
    if not np_present and sp == "none" and _root_action:
        warnings.append({
            "level": "critical",
            "title": "Double policy gap",
            "text": (
                "Double policy gap. Both existing and non-existent subdomains fall back to sp=none. "
                f"Your p={policy} only protects the root domain."
            ),
            "tags": ["np", "sp", "p"],
        })

    # 5. psd=y
    if psd == "y":
        warnings.append({
            "level": "critical",
            "title": "Public Suffix declaration",
            "text": (
                "This domain claims to be a Public Suffix Domain. Subdomains still get this "
                "policy, but each one becomes its own organizational domain, so mail from a "
                "subdomain no longer aligns with this domain or with a sibling under relaxed "
                "alignment, and legitimate mail can fail DMARC. On an ordinary domain this is "
                "a misconfiguration: remove psd=y or set psd=n."
            ),
            "tags": ["psd"],
        })

    # 6. p=none + no rua (already covered by #1 but with specific text)
    # Already handled above in the p=none branch of #1

    # 7. np=reject + p=none
    if np_val == "reject" and policy == "none":
        warnings.append({
            "level": "critical",
            "title": "Contradictory np vs p policy",
            "text": (
                "np=reject is stricter than p=none, so invented subdomains are protected "
                "while the root domain is not. The root domain is the easier target."
            ),
            "tags": ["np", "p"],
        })

    # 8. sp=reject + p=none
    if sp == "reject" and policy == "none":
        warnings.append({
            "level": "critical",
            "title": "Contradictory sp vs p policy",
            "text": (
                "Stricter policy on subdomains than the root domain. Same contradiction: "
                "the root domain is the easier target."
            ),
            "tags": ["sp", "p"],
        })

    # ── AMBER: Warnings ────────────────────────────────────

    # 9. t=y + p=reject
    if t_val == "y" and policy == "reject":
        warnings.append({
            "level": "advisory",
            "title": "Test mode weakens reject",
            "text": (
                "Test mode reduces your effective policy to p=quarantine. Spoofed mail lands in "
                "spam instead of being blocked. If testing is complete, remove t=y to enforce full rejection."
            ),
            "tags": ["t", "p"],
        })

    # 10. t=y + np=reject
    if t_val == "y" and np_val == "reject":
        warnings.append({
            "level": "advisory",
            "title": "Test mode weakens np=reject",
            "text": (
                "Test mode also drops np=reject to np=quarantine. Non-existent subdomain "
                "spoofing lands in spam instead of being blocked."
            ),
            "tags": ["t", "np"],
        })

    # 11. t=y + p=none
    if t_val == "y" and policy == "none":
        warnings.append({
            "level": "advisory",
            "title": "Test mode on p=none",
            "text": "Test mode on a policy that already permits everything. t=y has no effect here. Remove it.",
            "tags": ["t", "p"],
        })

    # 12. (removed) An absent psd= tag is not a defect. RFC 9989 section 4.7
    # makes the tag OPTIONAL with a default of "u", and psd=n published on a
    # name that is not the Organizational Domain terminates the tree walk
    # there, changing alignment scope and external rua authorization.

    # 13. fo=0 + ruf configured
    if fo == "0" and ruf:
        warnings.append({
            "level": "advisory",
            "title": "Underutilized failure reporting",
            "text": (
                "Failure reporting is configured but set to report only when both SPF and DKIM fail. "
                "You are missing most failure data. Set fo=1 to capture all failures."
            ),
            "tags": ["fo", "ruf"],
        })

    # 15. Deprecated tags present
    if deprecated_present:
        warnings.append({
            "level": "advisory",
            "title": "Removed tags present",
            "text": (
                f"The record still carries tags RFC 9989 removed, which RFC 9989-compliant "
                f"receivers ignore. Consider removing: {', '.join(deprecated_present)}."
            ),
            "tags": deprecated_present,
        })

    # 16. sp absent + p=reject
    if sp is None and policy == "reject":
        warnings.append({
            "level": "advisory",
            "title": "Implicit subdomain policy",
            "text": (
                "Subdomains inherit p=reject by default, which is correct. Setting sp=reject "
                "explicitly makes the record say what it means, so a later change to p= "
                "cannot loosen subdomains by accident."
            ),
            "tags": ["sp", "p"],
        })

    # 16. np absent at enforcing policy. An absent np falls back to sp, then
    # p (RFC 9989 section 4.7), so with an enforcing fallback there is no gap
    # to close; the plan row beside it says the tag is optional, and this
    # used to say "close potential gaps". Only a fallback of none is one.
    if not np_present and policy in ("reject", "quarantine"):
        if (np_resolved or "").lower() in ("reject", "quarantine"):
            _np_text = (
                f"No explicit non-existent subdomain policy. np is optional: it falls "
                f"back to {np_resolved_via}={np_resolved}, so non-existent subdomains "
                f"already get {np_resolved}."
            )
        else:
            _np_text = (
                f"No explicit non-existent subdomain policy. Falls back to "
                f"{np_resolved_via}={np_resolved}, which requests no action. "
                f"Consider adding np= to close the gap."
            )
        warnings.append({
            "level": "advisory",
            "title": "No explicit np= policy",
            "text": _np_text,
            "tags": ["np"],
        })

    # 17. p=none + rua configured
    if policy == "none" and rua:
        warnings.append({
            "level": "advisory",
            "title": "Monitoring mode",
            "text": (
                # The p row above this block carries the p=none sentence; said
                # here as well, the card printed it twice.
                "Monitoring mode. Review your aggregate reports and progress to "
                "p=quarantine then p=reject once every legitimate sender aligns."
            ),
            "tags": ["p", "rua"],
        })

    # ── BLUE: Informational ────────────────────────────────

    # 18. SPF evaluates MAIL FROM only under RFC 9989
    warnings.append({
        "level": "info",
        "title": "SPF alignment under RFC 9989",
        "text": "Under RFC 9989, SPF alignment is evaluated against the MAIL FROM (envelope sender) identity only, not HELO.",
        "tags": [],
    })

    # 19. p=reject + mailing list risk
    if policy == "reject":
        warnings.append({
            "level": "info",
            "title": "Mailing list participation",
            "text": (
                "p=reject can cause mail sent through mailing lists to be rejected: the list "
                "relays from its own servers, which breaks SPF alignment, and often edits the "
                "subject or footer, which breaks the DKIM signature. Lists that rewrite the From "
                "header avoid this. "
                "ARC (Authenticated Received Chain) helps, but not all receivers support it yet."
            ),
            "tags": ["p"],
        })

    # 20. RFC 9989 reporting split
    warnings.append({
        "level": "info",
        "title": "RFC 9989 reporting restructured",
        "text": "DMARC is now three documents: RFC 9989 for the core, RFC 9990 for aggregate reports, and RFC 9991 for failure reports.",
        "tags": [],
    })

    # 21. External reporting destinations
    if rua and "@" in rua:
        # Check if any rua destination is external
        rua_domains = []
        for uri in rua.split(","):
            uri = uri.strip()
            if "mailto:" in uri:
                email = uri.split("mailto:")[1].split("!")[0]
                if "@" in email:
                    rua_domains.append(email.split("@")[1])
        if rua_domains:
            _rd = sorted(set(rua_domains))
            warnings.append({
                "level": "info",
                "title": "External reporting destinations",
                "text": f"Aggregate reports are sent to domain{'s' if len(_rd) != 1 else ''}: {', '.join(_rd)}.",
                "tags": ["rua"],
            })

    return warnings


# ============================================================
# RFC 9989 Health Verdict (Prompt 3)
# ============================================================

def _calculate_dmarcbis_health(tags: Dict[str, str], policy: str, config_warnings: List[Dict]) -> Dict:
    """Evaluate the record and return one of five verdicts with a badge color
    and one-line summary.

    Returns:
      status   - "ready", "compatible", "monitoring", "attention", "misconfigured"
      label    - display label
      color    - "green", "blue", "amber", "red"
      summary  - one-line explanation
      reasons  - specific tags/combos that determined the verdict
    """
    critical = [w for w in config_warnings if w["level"] == "critical"]
    advisory = [w for w in config_warnings if w["level"] == "advisory"]

    deprecated_present = [t for t in RFC9989_RETIRED_TAGS if t in tags]
    # RFC 9989 section 4.7 makes psd= OPTIONAL with a default of "u", and
    # publishing psd=n on a name that is not the Organizational Domain
    # actively changes relaxed-alignment scope and external rua
    # authorization. It is not a readiness criterion. np and sp are
    # likewise both OPTIONAL and inherit from p= when absent, so neither
    # is read here; see the Ready/Compatible branches below.
    t_val = tags.get("t")
    rua = tags.get("rua")

    # ── Misconfigured (red) ─────────────────────────────────
    # Critical issues that actively undermine the record
    if critical:
        reasons = [w["title"] for w in critical]
        # Build a specific summary from the worst issue
        worst = critical[0]
        return {
            "status": "misconfigured",
            "label": "Misconfigured",
            "color": "red",
            "summary": f"This record has critical issues. {worst['text'].split('.')[0]}.",
            "reasons": reasons,
        }

    # ── Needs Attention (amber): p=none without rua ─────────
    # A valid record that asks for nothing and sends no reports. It is not
    # broken (the DMARC card is amber), so it is not "Misconfigured".
    if policy == "none" and not rua:
        return {
            "status": "attention",
            "label": "Needs Attention",
            "color": "amber",
            "summary": "This record blocks nothing and reports nothing.",
            "reasons": ["p=none (monitoring only)", "No aggregate reporting"],
        }

    # ── Monitoring (amber) ──────────────────────────────────
    # p=none with rua configured
    if policy == "none" and rua:
        return {
            "status": "monitoring",
            "label": "Monitoring",
            "color": "amber",
            "summary": (
                "This domain is in monitoring mode and is not yet protected against spoofing. "
                "Review your reports and progress toward an enforcing policy."
            ),
            "reasons": ["p=none (monitoring only)"],
        }

    # ── Needs Attention (amber) ─────────────────────────────
    # Enforcing but has dangerous combinations that weaken protection
    # These are the advisory warnings that actually weaken protection:
    # Only findings that lower enforcement belong here. "Underutilized
    # failure reporting" used to: it held paypal.com (p=reject, no removed
    # tags) at "In progress", for failure reports RFC 9991 governs and most
    # receivers never send. It stays a config warning on the card.
    _attention_titles = {
        "Test mode weakens reject", "Test mode weakens np=reject",
        "Weaker subdomain policy", "Weaker non-existent subdomain policy",
    }
    attention_triggers = [w["title"] for w in advisory if w["title"] in _attention_titles]

    if attention_triggers and policy in ("reject", "quarantine"):
        issues = ", ".join(t.lower() for t in attention_triggers[:3])
        reasons = list(attention_triggers)
        # The removed tags are still in the record and still worth a plan row.
        if deprecated_present:
            reasons.append(f"Removed tags: {', '.join(deprecated_present)}")
        return {
            "status": "attention",
            "label": "Needs Attention",
            "color": "amber",
            "summary": f"This record has an enforcing policy, but it is weakened by: {issues}.",
            "reasons": reasons,
        }

    # ── RFC 9989 Ready (green) ──────────────────────────────
    # Clean record, fully compliant. np and sp are unset here on purpose in
    # plenty of Ready records: both are OPTIONAL, and an absent tag inherits
    # from p= rather than leaving anything unprotected, so neither belongs
    # in a readiness gate.
    if (policy in ("reject", "quarantine")
            and not deprecated_present
            and t_val != "y"
            and rua
            and not critical):
        return {
            "status": "ready",
            "label": "RFC 9989 Ready",
            "color": "green",
            "summary": "This record is fully RFC 9989-compliant with no issues detected.",
            "reasons": [],
        }

    # ── RFC 9989 Compatible (blue) ──────────────────────────
    # Valid with minor gaps. np and sp being unset is not one of them (see
    # above), so neither appears here either.
    reasons = []
    if deprecated_present:
        reasons.append(f"Removed tags: {', '.join(deprecated_present)}")

    improvements = ". ".join(reasons) if reasons else "Minor improvements available"

    return {
        "status": "compatible",
        "label": "RFC 9989 Compatible",
        "color": "blue",
        "summary": f"This record works under RFC 9989 but has room for improvement. {improvements}.",
        "reasons": reasons,
    }


# ============================================================
# Migration Wizard
# ============================================================

def _build_why_dmarcbis(tags: Dict[str, str], policy: str, health_status: str, domain: str = "") -> Dict:
    """Build the 'Why RFC 9989?' education section, personalized to this domain's record."""

    sections: List[Dict[str, Any]] = []

    # Section 1: What is RFC 9989 (always shown)
    sections.append({
        "title": "What is RFC 9989 (DMARCbis)?",
        "content": (
            "RFC 9989 is the DMARC standard. Published in May 2026 on the IETF Standards Track, it "
            "replaces RFC 7489 and RFC 9091, the documents that defined DMARC until then. It is "
            "still widely called DMARCbis, the name it carried through the working group. It "
            "addresses real-world problems "
            "discovered over a decade of DMARC deployment: inconsistent parsing across receivers, "
            "unreliable percentage-based rollout, no protection for non-existent subdomains, and "
            "dependence on the manually-maintained Public Suffix List."
        ),
    })

    # Section 2: What's new (conditional based on domain's record)
    whats_new = []

    if "pct" in tags:
        whats_new.append(
            "Your record uses the pct tag. RFC 9989 removes pct because only values of 0 "
            "and 100 were reliably enforced by receivers. It is replaced by the t tag. t=y asks "
            "receivers to apply one level below the published policy. t=n, or no t tag, applies "
            "it in full."
        )

    if "np" not in tags:
        whats_new.append(
            "Your record doesn't have an np= tag. np, brought into RFC 9989 from RFC 9091, sets "
            "a policy for subdomains that were never created. Under RFC 7489 they inherited sp, "
            "or p when sp was absent, so the two could not be set separately."
        )

    dep_in_record = [t for t in ("rf", "ri") if t in tags]
    if dep_in_record:
        tag_list = " and ".join(dep_in_record)
        whats_new.append(
            f"Your record uses {tag_list} which {'is' if len(dep_in_record) == 1 else 'are'} removed in RFC 9989. "
            f"rf was redundant (only afrf was ever implemented) and ri was rarely respected by receivers."
        )

    # Always-show items
    whats_new.append(
        "RFC 9989 defines the record grammar more strictly. A report address without mailto:, "
        "a duplicated tag, an empty value or a malformed URI that older tools accepted is now "
        "invalid."
    )

    whats_new.append(
        "RFC 9989 replaces the Public Suffix List with a DNS tree walk, capped at 8 queries, "
        "and adds the psd= tag so a domain can declare its own status."
    )

    whats_new.append(
        "DMARC is now three documents: RFC 9989 for the core, RFC 9990 for aggregate "
        "reports, and RFC 9991 for failure reports."
    )

    sections.append({
        "title": "What changed from RFC 7489?",
        "items": whats_new,
    })

    # Section 3: Where this record stands on the readiness scale
    verdict_scale = [
        {"status": "misconfigured", "label": "Misconfigured", "color": "red"},
        {"status": "monitoring", "label": "Monitoring", "color": "amber"},
        {"status": "attention", "label": "Needs Attention", "color": "amber"},
        {"status": "compatible", "label": "Compatible", "color": "blue"},
        {"status": "ready", "label": "RFC 9989 Ready", "color": "green"},
    ]

    sections.append({
        "title": "Where does this record stand?",
        "content": (
            "This scale measures the record against RFC 9989, the current DMARC standard, plus "
            "two things this tool asks for that the standard leaves optional: an enforcing policy "
            "and an address for aggregate reports. Ready means it has both and uses the current "
            "tags. Compatible means it works but does not meet every readiness criterion. Anything below that has "
            "gaps worth closing. "
            f"This record is currently rated '{health_status}'."
        ),
        "verdict_scale": verdict_scale,
        "current_verdict": health_status,
    })

    # Section 4: Why does this matter
    sections.append({
        "title": "Why does this matter?",
        "content": (
            "When your domain can be spoofed, someone else can send phishing and fraud that "
            "appears to come from you. Your customers, partners, and employees see your name "
            "on it. The recipients who trusted it are harmed, and so is their trust in your "
            "real mail. RFC 9989 closes gaps "
            "RFC 7489 left open, particularly around non-existent subdomains and inconsistent "
            "receiver behavior."
        ),
    })

    # Section 5: What should I do
    sections.append({
        "title": "What should I do?",
        "content": "See Path to enforcement above for step-by-step instructions to reach RFC 9989 Ready status.",
    })

    return {"sections": sections}


def _dmarc_end_state(tags: Dict[str, str], domain: str = "", no_mail: bool = False) -> tuple:
    """The one enforcement end state for a DMARC record, and the edits to it.

    Returns (record, changes). Three panels used to propose a record for the
    same domain and none of them agreed: the Migration Path built its target
    from a fixed list of four tags, so it silently dropped adkim, aspf and
    anything else the record had; the Record Builder kept those but never
    added a rua when the record had none. Both now come from here, so the
    end state is one record.

    The readiness panel's suggested_record is deliberately not this: it is
    the next edit at the current policy, and it is labelled as such.
    """
    rec = {k.lower(): v for k, v in tags.items() if k}
    rec["v"] = "DMARC1"
    changes: List[Dict] = []

    # 1. Policy progression. p=reject is the end state.
    cur_p = (rec.get("p") or "none").lower()
    if cur_p != "reject":
        rec["p"] = "reject"
        changes.append({
            "tag": "p", "action": "changed", "old": cur_p, "value": "reject",
            "reason": ("Upgrade from quarantine to reject for full spoofing protection."
                       if cur_p == "quarantine" else
                       "Enforce reject to block spoofed mail. Use t=y if you need a testing period first."),
        })

    target_p = rec["p"]

    # 2. Subdomain policy, stated rather than inherited.
    cur_sp = (rec.get("sp") or "").lower()
    if cur_sp != target_p:
        rec["sp"] = target_p
        changes.append({
            "tag": "sp", "action": "changed" if cur_sp else "added",
            "old": cur_sp if cur_sp else "(not set)", "value": target_p,
            "reason": (f"Raises the subdomain policy to match p=; sp={cur_sp} applies a weaker "
                       "policy to every subdomain." if cur_sp else
                       "Makes the subdomain policy explicit; it already inherits the root policy."),
        })

    # 3. Non-existent subdomain policy.
    cur_np = (rec.get("np") or "").lower()
    if "np" not in rec:
        rec["np"] = target_p
        changes.append({
            "tag": "np", "action": "added", "value": target_p,
            "reason": "Makes the non-existent subdomain policy explicit; the tag comes from RFC 9091.",
        })
    elif cur_np == "none" and target_p == "reject":
        rec["np"] = "reject"
        changes.append({
            "tag": "np", "action": "changed", "old": "none", "value": "reject",
            "reason": "Closes non-existent subdomain gap. Matches root policy.",
        })

    # 4. Reporting. Without rua nothing in the end state can be verified,
    #    and the migration path's first step adds it, so the target has it.
    #    A domain that sends no mail has nothing to report on; its card
    #    calls rua optional, so the end state does not add one.
    if not rec.get("rua") and not no_mail:
        rec["rua"] = plan_records.rua_placeholder(domain or "example.com")
        changes.append({
            "tag": "rua", "action": "added", "value": rec["rua"],
            "reason": "Aggregate reporting address. Replace with your actual address.",
        })

    # 5. fo. RFC 9989 section 4.7: the tag is ignored without ruf=, and
    #    nothing here adds ruf, so fo only appears when ruf is already set.
    if rec.get("ruf"):
        cur_fo = rec.get("fo", "")
        if cur_fo != "1":
            rec["fo"] = "1"
            changes.append({
                "tag": "fo", "action": "changed" if cur_fo else "added",
                "old": cur_fo if cur_fo else "(not set)", "value": "1",
                "reason": "Reports when either SPF or DKIM fails, not just when both do.",
            })
    elif "fo" in rec:
        # fo only shapes failure reports, which need ruf=. The tag goes, and
        # the change list says so rather than dropping it silently.
        changes.append({
            "tag": "fo", "action": "removed", "old": rec.pop("fo"), "value": None,
            "reason": "Has no effect without a ruf= address (RFC 9989 section 4.7).",
        })

    # 6. Tags RFC 9989 retired.
    _dep_reasons = {
        "pct": "Removed in RFC 9989. Replaced by the t= tag.",
        "rf": "Removed in RFC 9989. Only afrf was ever implemented.",
        "ri": "Removed in RFC 9989. Receivers standardize on daily reports.",
    }
    for dep in RFC9989_RETIRED_TAGS:
        if dep in rec:
            changes.append({
                "tag": dep, "action": "removed", "old": rec[dep], "value": None,
                "reason": _dep_reasons[dep],
            })
            del rec[dep]

    # 7. Test mode has nothing left to test at full reject.
    if rec.get("t") == "y" and rec.get("p") == "reject":
        rec.pop("t", None)
        changes.append({
            "tag": "t", "action": "removed", "old": "y", "value": None,
            "reason": "Test mode is no longer needed at full reject enforcement.",
        })

    parts = [f"{k}={rec[k]}" for k in _RECORD_TAG_ORDER if k in rec]
    parts += [f"{k}={v}" for k, v in rec.items() if k not in _RECORD_TAG_ORDER]
    return "; ".join(parts), changes


def _build_migration_path(tags: Dict[str, str], policy: str, health_status: str, domain: str = "",
                          no_mail: bool = False) -> Optional[Dict]:
    """Generate a personalized step-by-step migration path to RFC 9989 Ready.

    Returns None if already RFC 9989 Ready.
    """
    if health_status == "ready":
        return {"status": "ready", "steps": [], "message": "No migration needed. This record is RFC 9989 Ready."}

    steps = []
    step_num = 0
    rua = tags.get("rua")
    sp = tags.get("sp")
    np_val = tags.get("np")
    fo = tags.get("fo", "0")
    has_ruf = bool(tags.get("ruf"))
    deprecated = [t for t in RFC9989_RETIRED_TAGS if t in tags]

    # Build the current record for before/after
    current_parts = []
    for part_key in ["v", "p", "sp", "np", "adkim", "aspf", "fo", "rua", "ruf", "pct", "rf", "ri", "psd", "t"]:
        if part_key in tags:
            current_parts.append(f"{part_key}={tags[part_key]}")

    rua_placeholder = rua if rua else plan_records.rua_placeholder(domain or "example.com")

    # Every step starts from the record as it stands and changes only the tags
    # the step is about. Rebuilding each record from p, t and rua dropped sp,
    # adkim, aspf and the rest, so step 2 silently changed the subdomain policy.
    _tag_order = ["v", "p", "sp", "np", "adkim", "aspf", "fo", "rua", "ruf",
                  "pct", "rf", "ri", "psd", "t"]
    _working = dict(tags)
    _working["v"] = "DMARC1"

    def _record(**changes):
        for key, val in changes.items():
            if val is None:
                _working.pop(key, None)
            else:
                _working[key] = val
        keys = [k for k in _tag_order if k in _working]
        keys += [k for k in _working if k not in _tag_order]
        return "; ".join(f"{k}={_working[k]}" for k in keys)

    # Step: Remove the retired tags, first. Every later step's record is
    # built on the cleaned base, as every plan row and the record builder
    # are. As the last step, steps 1 to 3 on github.com carried pct=100
    # into records the plan had just told the reader to take it out of.
    if deprecated:
        step_num += 1
        steps.append({
            "step": step_num,
            "action": f"Remove the tags RFC 9989 removed: {', '.join(deprecated)}",
            "why": "These tags are ignored by RFC 9989 receivers. Removing them cleans up the record.",
            "record_after": _record(**{t: None for t in deprecated}),
            "tags_changed": deprecated,
        })

    # Step: Add reporting if missing
    if not rua and not no_mail:
        step_num += 1
        steps.append({
            "step": step_num,
            "action": "Add aggregate reporting",
            "why": "Without rua=, you have zero visibility into authentication results.",
            "record_after": _record(p=policy or "none", rua=rua_placeholder),
            "tags_changed": ["rua"],
        })

    # Step: Review reports (for p=none)
    if policy == "none":
        step_num += 1
        steps.append({
            "step": step_num,
            "action": "Review aggregate reports until the sender inventory is stable",
            "why": (
                "Identify every legitimate sender and fix their SPF or DKIM alignment "
                "before enforcing. Move on when a full reporting cycle shows no new "
                "legitimate sources, not on a date."
            ),
            "tags_changed": [],
        })

        # Step: Test quarantine
        step_num += 1
        steps.append({
            "step": step_num,
            "action": "Test quarantine with t=y",
            "why": (
                "t=y asks RFC 9989 receivers to apply one level below the published policy, "
                "so they treat p=quarantine; t=y as p=none. Receivers still on RFC 7489 ignore "
                "t and quarantine in full. Publish this step only when your reports already "
                "show no legitimate failures."
            ),
            "record_after": _record(p="quarantine", t="y"),
            "tags_changed": ["p", "t"],
        })

        # Step: Enforce quarantine
        step_num += 1
        steps.append({
            "step": step_num,
            "action": "Enforce quarantine by removing t=y",
            "why": "Once reports show no legitimate mail failures, enforce quarantine.",
            "record_after": _record(t=None),
            "tags_changed": ["t"],
        })

    # Step: Test reject (for quarantine or just-promoted)
    if policy in ("none", "quarantine"):
        step_num += 1
        steps.append({
            "step": step_num,
            "action": "Test reject with t=y",
            "why": (
                "t=y asks RFC 9989 receivers to apply one level below the published policy, "
                "so they treat p=reject; t=y as p=quarantine. Receivers still on RFC 7489 ignore "
                "t and reject in full. Publish this step only when quarantine has run with no "
                "legitimate failures."
            ),
            "record_after": _record(p="reject", t="y"),
            "tags_changed": ["p", "t"],
        })

        # Step: Enforce reject
        step_num += 1
        steps.append({
            "step": step_num,
            "action": "Enforce reject by removing t=y",
            "why": "Full protection. Mail failing authentication is blocked.",
            "record_after": _record(t=None),
            "tags_changed": ["t"],
        })

    # Step: Fix a weaker sp if present. At any starting policy: the path ends
    # at p=reject, and sp=none or sp=quarantine would leave subdomains below
    # it (and np, when absent, inherits sp).
    if sp in ("none", "quarantine"):
        step_num += 1
        steps.append({
            "step": step_num,
            "action": f"Align subdomain policy: change sp={sp} to sp=reject",
            "why": ("Close the subdomain policy gap. With sp=none, mail from any subdomain receives no policy at all, so each receiver applies only its own filtering."
                    if sp == "none" else
                    "With sp=quarantine, mail from a subdomain that fails DMARC goes to spam instead of being rejected, and np inherits the same weaker policy."),
            "record_after": _record(sp="reject"),
            "tags_changed": ["sp"],
        })

    # Step: Set fo=1 if needed. RFC 9989 section 4.7: "This tag's content
    # MUST be ignored if a ruf tag is not also specified", so this step only
    # applies when the current record already sets ruf. Without ruf, fo has
    # no effect regardless of its value.
    if has_ruf and (fo == "0" or "fo" not in tags):
        step_num += 1
        steps.append({
            "step": step_num,
            "action": "Set fo=1 for full failure visibility",
            "why": (
                "fo=0 reports only when every mechanism fails. fo=1 reports when "
                "either SPF or DKIM fails. The tag has no effect unless ruf= is "
                "also set."
            ),
            "tags_changed": ["fo"],
        })

    # Step: make the subdomain policies explicit. Only tags that are absent:
    # by this step the path is at p=reject, so both inherit reject and neither
    # changes what receivers do (sp=none is the step above). sp is an RFC 7489
    # tag and np comes from RFC 9091, so neither is an "RFC 9989 tag".
    dmarcbis_needed = []
    if not sp:
        dmarcbis_needed.append("sp=reject")
    if not np_val:
        dmarcbis_needed.append("np=reject")

    if dmarcbis_needed:
        step_num += 1
        steps.append({
            "step": step_num,
            "action": f"Make subdomain policy explicit: {', '.join(dmarcbis_needed)}",
            "why": (
                "Neither changes what receivers do here, since both already inherit reject. "
                "They make the record say what it means, so a later change to p= cannot "
                "loosen subdomains by accident."
                if len(dmarcbis_needed) > 1 else
                "It does not change what receivers do here, since it already inherits reject. "
                "It makes the record say what it means, so a later change to p= cannot "
                "loosen subdomains by accident."
            ),
            "record_after": _record(**{t.split("=")[0]: "reject" for t in dmarcbis_needed}),
            "tags_changed": [t.split("=")[0] for t in dmarcbis_needed],
        })

    # Final target record. The same end state the Record Builder recommends,
    # from the same function, so the two panels cannot propose different
    # records for one domain. fo=1 is only meaningful alongside ruf= (RFC
    # 9989 section 4.7), which _dmarc_end_state enforces.
    target, _ = _dmarc_end_state(tags, domain, no_mail)

    return {
        "status": "migration",
        "steps": steps,
        "total_steps": len(steps),
        "target_record": target,
    }


# ============================================================
# Record Builder ("Fix It For Me")
# ============================================================

# Canonical tag order for generated records
_RECORD_TAG_ORDER = ["v", "p", "sp", "np", "adkim", "aspf", "fo", "psd", "t", "rua", "ruf"]


def _build_record_builder(
    tags: Dict[str, str],
    policy: str,
    health_status: str,
    record: Optional[str],
    config_warnings: List[Dict],
    domain: str = "",
    no_mail: bool = False,
) -> Dict:
    """Build the Record Builder payload.

    Returns a dict with current_record, recommended_record, changes list,
    deploy instructions, and edge-case flags.
    """
    has_record = bool(record and record.strip())

    # ── No existing record ─────────────────────────────────────
    if not has_record:
        safe_domain = domain
        # No fo=1 here: RFC 9989 section 4.7 requires a ruf= tag for fo to
        # have any effect, and this starter record does not add one.
        rec = f"v=DMARC1; p=none; rua={plan_records.rua_placeholder(safe_domain)}"
        return {
            "mode": "first_record",
            "current_record": None,
            "recommended_record": rec,
            "changes": [{
                "tag": "p", "action": "added", "value": "none",
                "reason": "Start with monitoring to review aggregate reports before enforcing.",
            }, {
                "tag": "rua", "action": "added", "value": plan_records.rua_placeholder(safe_domain),
                "reason": "Aggregate reporting address. Replace with your actual address.",
            }],
            "deploy": _deploy_instructions(domain, record),
        }

    # ── Already RFC 9989 Ready ─────────────────────────────────
    if health_status == "ready":
        suggestions = _ready_suggestions(tags)
        return {
            "mode": "ready",
            "current_record": record,
            "recommended_record": record,
            "changes": [],
            "suggestions": suggestions,
            "deploy": _deploy_instructions(domain, record),
        }

    # ── Build recommended record from current ──────────────────
    # One end state, shared with the Migration Path's target record.
    rec_tags: Dict[str, str] = {}
    for part in (record or "").split(";"):
        part = part.strip()
        if "=" in part:
            k, _, v = part.partition("=")
            rec_tags.setdefault(k.strip().lower(), v.strip())

    recommended, changes = _dmarc_end_state(rec_tags, domain, no_mail)

    return {
        "mode": "fix",
        "current_record": record,
        "recommended_record": recommended,
        "changes": changes,
        "deploy": _deploy_instructions(domain, record),
    }


def _ready_suggestions(tags: Dict[str, str]) -> List[Dict]:
    """Optional suggestions for already-ready records."""
    suggestions = []
    if "ruf" not in tags:
        suggestions.append({
            "tag": "ruf",
            "reason": "Consider adding failure reporting (ruf=) for per-message forensic data.",
        })
    return suggestions


def _deploy_instructions(domain: str, record: Optional[str]) -> Dict:
    """Build deployment instructions."""
    host = f"_dmarc.{domain}"
    return {
        "host": host,
        "replace_existing": bool(record and record.strip()),
        "note_ttl": "Changes typically propagate within minutes, depending on your DNS provider's TTL.",
    }


# ============================================================
# SPF
# ============================================================

def _is_null_spf(record: Optional[str]) -> bool:
    """Detect a null SPF record: v=spf1 -all with no senders.
    Only ``v=spf1 -all`` is the conventional declaration that a domain sends no
    mail, so ``v=spf1 ~all`` is not treated as null SPF."""
    if not record:
        return False
    parts = record.strip().lower().split()
    if len(parts) == 2 and parts[0] == "v=spf1" and parts[1] == "-all":
        return True
    return False


def transform_spf(raw: Dict, has_mx: bool = True) -> Dict:
    # Set by run_full_audit when the audited name is a CNAME. No record can
    # sit beside it, so the null SPF offer has to name the target instead.
    cname_target = raw.get("cname_target")
    # The apex TXT lookup never completed. "No SPF record published" would
    # be a claim about the domain that this audit did not establish.
    if raw.get("status") == "unavailable":
        return _lookup_unavailable_card("SPF", raw, "SPF record")

    # A v=spf1 record the version match rejects (no space after v=spf1).
    if raw.get("malformed_record"):
        return _malformed_version_tag_card(
            "SPF", raw, raw["malformed_record"],
            "Receivers treat the domain as having no SPF record, so no sending "
            "server is authorized and SPF gives DMARC no alignment path.",
            "Republish the TXT record at <strong>" + _e(raw.get("domain", "")) + "</strong> "
            "starting with <strong>v=spf1</strong> followed by a space, with a space "
            "between each mechanism.",
        )

    # More than one v=spf1 record at the name. RFC 7208 section 4.5 makes that a
    # PermError for the whole evaluation. The record field is empty on this path
    # because there is no single record to show, and the branches below read an
    # empty record as absence, so this has to be handled before them.
    _multiple = raw.get("multiple_records")
    if _multiple:
        _n = len(_multiple)
        _details = [
            {"type": "error", "text": f"{_n} v=spf1 records published at this domain"},
        ]
        for _rec in _multiple:
            _details.append({"type": "info", "text": _rec})
        for _issue in raw.get("issues", []):
            _details.append(_issue_to_detail(_issue))
        return {
            "name": "SPF",
            "status": "fail",
            "pill_label": "Multiple records",
            "verdict": f"{_n} SPF records published (RFC 7208 requires exactly one)",
            "record": None,
            "multiple_records": list(_multiple),
            "configured": True,
            "explanation": (
                f"This domain publishes <strong>{_n}</strong> separate v=spf1 records. "
                "<a href=\"https://datatracker.ietf.org/doc/html/rfc7208\" target=\"_blank\" rel=\"noopener\">RFC 7208</a> "
                "section 4.5 requires exactly one, and a receiver that finds more than one "
                "returns PermError and evaluates neither. The effect is the same as having "
                "no SPF record at all, except that it is harder to spot: the records are "
                "published and look correct in isolation."
            ),
            "details": _details,
            "fix": (
                "Merge these into a single v=spf1 record. Combine every authorized IP "
                "address and include into one record, keep one <strong>all</strong> "
                "mechanism at the end, and delete the others. Watch the 10-lookup limit "
                "while merging."
            ),
            "fix_records": None,
            "deliverability": (
                "Every message from this domain currently fails SPF with a PermError, so "
                "SPF cannot contribute to DMARC alignment. Expect spam folder placement at "
                "receivers that weight SPF, until the records are merged."
            ),
        }

    status = _map_status(raw.get("status", "error"))
    record = raw.get("record")
    pill_label = None
    null_spf = _is_null_spf(record)
    # A term that matches every sender, in this record or in one an include
    # or redirect reaches (RFC 7208 section 5.2). The domain is as open as
    # with a top-level +all, whatever its record ends in.
    _open_terms = raw.get("open_terms") or []
    _opened_by = (_open_terms[0].get("via") or _open_terms[0].get("term")) if _open_terms else None
    # The engine lists only terms a receiver reaches within 10 lookups, so
    # with a long record the opening term still passes a forger before any
    # PermError (RFC 7208 section 4.6.4 counts lookups as evaluation goes).
    _permerror_scope = (
        f"a sender the record has not matched within 10 lookups. {_opened_by} "
        "comes before that point, so it still passes every sender that reaches it"
        if _open_terms else "any message from this domain")

    # Verdict
    if null_spf:
        verdict = "Null SPF (domain does not send email)"
        pill_label = "No mail"
    elif not record and not has_mx:
        verdict = "No SPF record (no mail)"
        pill_label = "No mail"
    elif not record:
        verdict = "No SPF record published"
        pill_label = "Missing"
    else:
        all_mech = raw.get("all_mechanism") or ""
        lookups = raw.get("lookup_count", 0)
        if all_mech == "+all" or _open_terms:
            verdict = "Authorizes the entire internet to send as you"
        elif lookups > 10:
            verdict = (f"SPF is invalid ({lookup_ratio_text(lookups, raw.get('lookup_truncated'))}"
                       " lookups, PermError)")
        elif not all_mech and raw.get("has_redirect"):
            verdict = "SPF configured (via redirect)"
        elif not all_mech:
            verdict = "Configured but missing an all mechanism"
        else:
            verdict = "SPF record configured"

    # Explanation
    if null_spf:
        all_mech = raw.get("all_mechanism") or ""
        explanation = (
            f"This domain publishes a null SPF record (<strong>v=spf1 {_e(all_mech)}</strong>), "
            f"which explicitly declares that no servers are authorized to send email for this domain. "
            f"This is correct configuration for domains that do not send email."
        )
    elif not record and not has_mx and cname_target:
        explanation = (
            "No SPF record found, and this domain has no MX records. "
            f"<strong>{_e(raw.get('domain', ''))}</strong> is a CNAME to "
            f"<strong>{_e(cname_target)}</strong>, and a CNAME cannot share its name with any "
            "other record (RFC 1034 section 3.6.2, RFC 2181 section 10.1), so no SPF record "
            "can be published at this name. Receivers checking SPF here follow the CNAME and "
            "read the TXT records at the target."
        )
    elif not record and not has_mx:
        # No MX says nothing about outbound mail: send-only domains have
        # none. It does not settle inbound either: without MX, mail goes to
        # the domain's own address (RFC 5321 section 5.1).
        explanation = (
            "No SPF record found, and this domain has no MX records. If it sends "
            "no email, publish <strong>v=spf1 -all</strong> to say so."
        )
    elif not record:
        explanation = (
            "No SPF record found. SPF (<a href=\"https://datatracker.ietf.org/doc/html/rfc7208\" target=\"_blank\" rel=\"noopener\">RFC 7208</a>) specifies which IP addresses are authorized "
            "to send email for your domain. Without it, receiving servers cannot use SPF to "
            "validate whether a message originated from your mail infrastructure."
        )
    else:
        all_mech = raw.get("all_mechanism") or ""
        lookups = raw.get("lookup_count", 0)

        if all_mech == "-all":
            explanation = (
                "SPF record ends with <strong>-all</strong> (hardfail): servers not listed "
                "here are not authorized to send mail for this domain. The SPF result feeds "
                "DMARC, and the DMARC policy decides what happens to mail that fails. "
                "With DMARC in place, -all and ~all are both sound choices."
            )
        elif all_mech == "~all":
            explanation = (
                "SPF record ends with <strong>~all</strong> (softfail): servers not listed "
                "here are not authorized to send mail for this domain. The SPF result feeds "
                "DMARC, and the DMARC policy decides what happens to mail that fails. "
                "With DMARC in place, ~all and -all are both sound choices."
            )
        elif all_mech == "?all":
            explanation = (
                "SPF record uses <strong>?all</strong> (neutral). Per <a href=\"https://datatracker.ietf.org/doc/html/rfc7208\" target=\"_blank\" rel=\"noopener\">RFC 7208</a>, this means the domain "
                "makes no assertion about unlisted servers. A neutral result is not an SPF pass. "
                "Only an SPF pass can satisfy DMARC's SPF alignment requirement."
            )
        elif all_mech == "+all":
            explanation = (
                "SPF record uses <strong>+all</strong>, which authorizes every server on the "
                "internet to send as your domain, so SPF passes for anyone. This is almost "
                "certainly a misconfiguration."
            )
        elif not all_mech and raw.get("has_redirect"):
            explanation = (
                "SPF record uses a <strong>redirect</strong> modifier instead of an explicit "
                "<strong>all</strong> mechanism. The SPF evaluation is delegated to another domain's record."
            )
        elif not all_mech:
            explanation = (
                "SPF record is missing an <strong>all</strong> mechanism. Per <a href=\"https://datatracker.ietf.org/doc/html/rfc7208\" target=\"_blank\" rel=\"noopener\">RFC 7208</a> section 4.7, "
                "if processing reaches the end of the record without a match, the result is neutral. "
                "This means unlisted servers produce no SPF pass and cannot contribute to DMARC alignment."
            )
        else:
            explanation = "SPF record found."

        if _open_terms and all_mech != "+all":
            explanation = (
                f"<strong>{_e(_opened_by or "")}</strong> authorizes every server on the internet "
                f"before the record reaches its end, so SPF passes for "
                + ("every sender an earlier -, ~ or ? term has not already matched"
                   if _open_terms[0].get("narrowed") else "anyone")
                + f" and the closing "
                f"<strong>{_e(all_mech or 'all')}</strong> is never reached for them. A forger "
                "passes SPF with your domain aligned, which passes DMARC too. "
                "<a href=\"https://datatracker.ietf.org/doc/html/rfc7208#section-5.2\" "
                "target=\"_blank\" rel=\"noopener\">RFC 7208 section 5.2</a>: an include "
                "matches when the record it names passes."
            )

        if lookups and lookups > 10:
            explanation += (
                f" <strong>Critical:</strong> This SPF record has a PermError because it requires "
                f"{lookup_count_text(lookups, raw.get('lookup_truncated'))} DNS lookups, "
                f"exceeding the 10-lookup limit "
                f"(<a href=\"https://datatracker.ietf.org/doc/html/rfc7208#section-4.6.4\" target=\"_blank\" rel=\"noopener\">RFC 7208 section 4.6.4</a>). "
                f"Receivers must return PermError once the limit is exceeded. "
                f"A PermError is not a pass, so SPF cannot "
                f"satisfy DMARC alignment for {_permerror_scope}. Audit your "
                f"includes and remove services you no longer use. "
                + ARTICLE_SPF_LOOKUPS
            )
        elif spf_lookup_band(lookups) == "near":
            explanation += (
                f" <strong>Note:</strong> SPF uses {lookups} of the allowed 10 DNS lookups "
                f"(<a href=\"https://datatracker.ietf.org/doc/html/rfc7208#section-4.6.4\" target=\"_blank\" rel=\"noopener\">RFC 7208 section 4.6.4</a>). "
                f"{SPF_AT_LIMIT if lookups == 10 else 'Approaching the limit. Plan for headroom before adding new services.'} "
                + ARTICLE_SPF_LOOKUPS
            )

    # Details
    details = []
    if null_spf:
        all_mech = raw.get("all_mechanism") or ""
        details.append({"type": "good", "text": f"Null SPF record (v=spf1 {_e(all_mech)})"})
        details.append({"type": "good", "text": "Explicitly declares this domain does not send email"})
        status = "pass"
    elif not record and not has_mx:
        details.append({"type": "info", "text": "No SPF record and no MX records"})
        details.append({"type": "info", "text": "This domain does not appear to send email"})
        status = "warn"
    elif not record:
        # No SPF record but domain has MX (sends/receives mail) -- critical failure
        status = "fail"
        for issue in raw.get("issues", []):
            details.append(_issue_to_detail(issue))
    elif record:
        lookups = raw.get("lookup_count", 0)
        # spf_recursive is the one source for lookup-limit findings, and they
        # arrive with the issues below. This budget line is only for a record
        # it had nothing to say about; adding it as well put the same finding
        # on the card up to three times.
        _limit_reported = any(
            i.get("kind") == "lookup_limit"
            for i in (raw.get("spf_recursive") or {}).get("issues", [])
        )
        _band = spf_lookup_band(lookups, raw.get("spf_indeterminate"))
        if _limit_reported:
            pass
        elif _band == "unknown":
            # The count is a floor, so it is not reported as within the limit.
            details.append({"type": "info",
                            "text": (f"At least {lookups} DNS lookup{'s' if lookups != 1 else ''}. "
                                     "A lookup in the chain did not complete, so the total is not known")})
        elif _band == "ok":
            details.append({"type": "good",
                            "text": (f"{lookups} DNS lookup{'s' if lookups != 1 else ''} "
                                     "(well within the 10-lookup limit)")})
        elif _band == "near":
            details.append({"type": "warning", "text": f"{lookups} DNS lookups ({'at' if lookups == 10 else 'near'} the 10-lookup limit)"})
        else:
            details.append({"type": "error", "text": f"{lookups} DNS lookups. Past 10 lookups, receivers must return PermError (RFC 7208 section 4.6.4). PermError is not a pass, so SPF cannot satisfy DMARC for {_permerror_scope}."})

        all_mech = raw.get("all_mechanism") or ""
        if _open_terms and all_mech != "+all":
            details.append({"type": "error",
                            "text": (f"{all_mech or 'The end of the record'} is never reached for most "
                                     f"senders: {_opened_by} authorizes every server first")})
        elif all_mech == "-all":
            details.append({"type": "good", "text": "-all (hardfail): servers not listed are not authorized"})
        elif all_mech == "~all":
            details.append({"type": "good", "text": "~all (softfail): servers not listed are not authorized"})
        elif all_mech == "?all":
            details.append({"type": "warning", "text": "Neutral (?all): unlisted servers get a neutral result, which gives DMARC nothing"})
        elif all_mech == "+all":
            details.append({"type": "error", "text": "+all authorizes every server (misconfiguration)"})

        includes = raw.get("include_count", 0)
        if includes:
            details.append({"type": "info", "text": f"{includes} include mechanism{'s' if includes != 1 else ''}"})

        ip4_count = raw.get("ip4_count", 0)
        ip6_count = raw.get("ip6_count", 0)
        if ip4_count or ip6_count:
            parts = []
            if ip4_count:
                parts.append(f"{ip4_count} IPv4")
            if ip6_count:
                parts.append(f"{ip6_count} IPv6")
            details.append({"type": "info", "text": f"Direct IP authorization: {', '.join(parts)}"})

        # Append all issues from the audit engine (syntax_errors already merged into issues)
        for issue in raw.get("issues", []):
            details.append(_issue_to_detail(issue))
    else:
        for issue in raw.get("issues", []):
            details.append(_issue_to_detail(issue))

    # Override status based on critical SPF issues
    if record and not null_spf:
        all_mech = raw.get("all_mechanism") or ""
        lookups = raw.get("lookup_count", 0)
        has_engine_errors = any(
            i.get("severity") == "error" for i in raw.get("issues", [])
        )
        if all_mech == "+all" or _open_terms:
            status = "fail"
        elif lookups and lookups > 10:
            status = "fail"
        elif has_engine_errors:
            status = "fail"
        elif raw.get("wide_terms") or raw.get("terms_after_all"):
            # A range of an IPv4 /8 or wider (or IPv6 /16) authorizes millions
            # of servers, and a term after all authorizes nobody although it
            # reads as a sender. Both work, so warn, not fail.
            status = "warn"
        elif raw.get("spf_indeterminate"):
            # At least one lookup in the chain never answered, so the lookup
            # count is a floor rather than a total. Do not certify the record.
            status = "warn"
        elif ((all_mech in ("-all", "~all")
               or (not all_mech and raw.get("has_redirect")
                   # The target's ending is this record's (RFC 7208 section
                   # 6.1). None: the target could not be read, as before.
                   and raw.get("redirect_all") in ("-all", "~all", None)))
              and lookups <= 10 and not has_engine_errors):
            # ~all and -all both pass: DMARC is the policy layer, so the
            # choice between softfail and hardfail is the operator's.
            # Lenient parser recovered a valid record with a proper all mechanism
            # and within lookup limits.  Syntax warnings (e.g. missing spaces)
            # should not downgrade the card to "warn" -- show "pass" with the
            # warning details visible in the card body.
            #
            # A record ending in redirect= gets the same rule. It used to fall
            # through to the engine status, so 10 lookups was warn on a
            # redirect record and pass on a -all one. The lookup band shows
            # in the card details either way.
            status = "pass"

    # Fix
    fix = None
    if null_spf:
        # Null SPF is correct, no fix needed
        pass
    elif not record and not has_mx and cname_target:
        fix = (
            f"Publish the null SPF record (<strong>v=spf1 -all</strong>) at "
            f"<strong>{_e(cname_target)}</strong>, the CNAME target, if that name does not "
            f"send email either. To publish it at <strong>{_e(raw.get('domain', ''))}</strong> "
            "instead, replace the CNAME with A or AAAA records first."
        )
    elif not record and not has_mx:
        fix = (
            "Publish a null SPF record (<strong>v=spf1 -all</strong>) to explicitly declare "
            "that no IP addresses are authorized to send email for this domain."
        )
    elif not record:
        fix = (
            "Publish an SPF TXT record listing the IP addresses and services authorized to send "
            "email for your domain. Requires identifying all legitimate senders (mail server, ESP, "
            "marketing platforms) and staying within the 10 DNS lookup limit."
        )
    else:
        # What breaks the record first: a warning listed earlier (ptr is
        # discouraged) used to supply the fix on a card failing for a
        # syntax error.
        fix = (_first_fix([i for i in raw.get("issues", []) if i.get("severity") == "error"])
               or _first_fix(raw.get("issues", [])))
        if not fix and record:
            all_mech = raw.get("all_mechanism") or ""
            lookups = raw.get("lookup_count", 0)
            if all_mech in ("?all", "+all") and lookups and lookups > 10:
                fix = (
                    "Change the all mechanism to <strong>~all</strong> (softfail) or <strong>-all</strong> (hardfail). "
                    "Also reduce SPF lookups to 10 or fewer by removing includes for services you no longer use "
                    "or consolidating senders."
                )
            elif all_mech in ("?all", "+all"):
                fix = "Change the all mechanism to <strong>~all</strong> (softfail) or <strong>-all</strong> (hardfail)."
            elif lookups and lookups > 10:
                fix = (
                    "Your SPF record has a PermError and is not functional. Reduce to 10 or fewer "
                    "DNS lookups by auditing your includes: remove services you no longer use, "
                    "consolidate senders where possible, and verify each include is still needed."
                )

    # Fix records -- copy-paste DNS records for missing records only
    # SPF mechanism changes (+all -> ~all) are excluded because they require
    # verifying all legitimate senders first.
    fix_records = []
    domain_name = raw.get("domain", "")
    if null_spf:
        pass
    elif cname_target:
        # A record at a CNAME's own name cannot be published (RFC 1034
        # section 3.6.2), so there is nothing to copy and paste here. The fix
        # text names the target instead.
        pass
    elif not record and not has_mx:
        fix_records.append({
            "type": "TXT",
            "host": domain_name,
            "value": "v=spf1 -all",
            "comment": "Null SPF: declares this domain does not send email",
        })
    # No copy-paste for starter SPF -- user must identify their authorized senders first

    # Deliverability context
    _deliverability = None
    if null_spf or (not record and not has_mx):
        pass  # No deliverability concern for non-mail domains
    elif not record:
        _deliverability = (
            "Without SPF, receivers cannot verify that your email server is authorized "
            "to send for your domain. This is one of the most common causes of emails "
            "landing in spam. Every major email provider checks SPF."
        )
    elif record:
        _lookups = raw.get("lookup_count", 0)
        _all = raw.get("all_mechanism", "")
        if _all == "+all":
            _deliverability = (
                "+all authorizes every server on the internet to send as your domain, so SPF "
                "passes for anyone."
            )
        elif _lookups and _lookups > 10:
            _deliverability = (
                f"Your SPF record requires {lookup_count_text(_lookups, raw.get('lookup_truncated'))} "
                f"DNS lookups, exceeding the 10-lookup limit. "
                f"Receivers return PermError. Some or all of your mail fails SPF, depending on "
                f"the order of the record. For that mail, DMARC relies on DKIM alone. "
                f"Every email platform you add (Mailchimp, Salesforce, "
                f"HubSpot, SendGrid) consumes lookups. Audit your includes: remove "
                f"services you no longer use and consolidate senders where possible."
            )
        elif spf_lookup_band(_lookups) == "near":
            _deliverability = (
                f"Your SPF record uses {_lookups} of 10 allowed DNS lookups. "
                f"{SPF_AT_LIMIT if _lookups == 10 else 'You are close to the limit. Plan carefully before adding new sending services like Mailchimp, HubSpot, or SendGrid.'}"
            )

    return {
        "name": "SPF",
        "status": status,
        "pill_label": pill_label if not record else None,
        "verdict": verdict,
        "record": record,
        "configured": bool(record),
        "explanation": explanation,
        "details": details,
        "fix": fix,
        "fix_records": fix_records if fix_records else None,
        "spf_deep": _build_spf_deep_analysis(raw) if record else None,
        "ttl_info": format_ttl(raw.get("ttl")),
        "deliverability": _deliverability,
        "open_terms": [{"term": o.get("term"), "domain": o.get("domain"), "via": o.get("via"),
                        "union": bool(o.get("union"))}
                       for o in _open_terms],
        "all_mechanism": raw.get("all_mechanism"),
    }


# ============================================================
# SPF Deep Analysis (Prompt 7)
# ============================================================

_SPF_PROVIDER_MAP = {
    "_spf.google.com": "Google Workspace",
    "spf.protection.outlook.com": "Microsoft 365",
    "sendgrid.net": "SendGrid",
    "amazonses.com": "Amazon SES",
    "mailgun.org": "Mailgun",
    "servers.mcsv.net": "Mailchimp",
    "_spf.salesforce.com": "Salesforce",
    "mail.zendesk.com": "Zendesk",
    "spf.mandrillapp.com": "Mandrill",
    "_spf.firebasemail.com": "Firebase",
    "spf.messagelabs.com": "Symantec/Broadcom",
    "_spf.intuit.com": "Intuit",
    "hubspot.com": "HubSpot",
    "aspmx.pardot.com": "Pardot/Salesforce",
    "_spf.protonmail.ch": "Proton Mail",
    "spf.constantcontact.com": "Constant Contact",
    "_netblocks.mimecast.com": "Mimecast",
    "pphosted.com": "Proofpoint",
    "_spf.mx.cloudflare.net": "Cloudflare",
    "zoho.com": "Zoho",
    "mktomail.com": "Marketo",
    "outbound.mailhop.org": "DuoCircle",
    "spf.brevo.com": "Brevo",
    "secureserver.net": "GoDaddy",
    "spf.mailkit.eu": "Omnivery/Mailkit",
    "mailkit.eu": "Omnivery/Mailkit",
    "omnivery.com": "Omnivery",
}

_ALL_EXPLANATIONS = {
    "~all": (
        "Servers not listed are not authorized. Receivers treat a softfail as a signal "
        "and leave the outcome to DMARC."
    ),
    "-all": (
        "Servers not listed are not authorized. Some receivers reject on SPF fail before "
        "DMARC runs (RFC 9989 section 7.1), so a message that would pass DMARC on DKIM "
        "alone can still bounce."
    ),
    "+all": (
        "+all authorizes every server on the internet to send as your domain, so SPF "
        "passes for anyone. This is a misconfiguration."
    ),
    "?all": ("?all gives unlisted servers a neutral result, which is not a pass, so it "
             "gives DMARC nothing. Receivers that use SPF alone get no signal."),
}


def _build_spf_deep_analysis(raw: Dict) -> Optional[Dict]:
    """Build deep SPF analysis: mechanism breakdown, provider mapping, misconfigs, optimization."""
    record = raw.get("record")
    if not record:
        return None


    parts = record.strip().split()
    mechanisms = []
    all_mechanism = None
    lookups = raw.get("lookup_count", 0)
    has_ptr = False

    for part in parts:
        if part.lower() == "v=spf1":
            continue
        if all_mechanism:
            # RFC 7208 section 5.1: nothing after the first all is evaluated.
            break

        # Determine type and lookup cost. An explicit qualifier is legal on
        # every mechanism (RFC 7208 section 4.6.2), so classify the token
        # with the qualifier removed. "raw" still shows what is published.
        stripped = part.lstrip("+-~?")
        p_lower = stripped.lower()
        cost = 0
        mech_type = "unknown"
        provider = None
        value = stripped

        if p_lower.startswith("include:"):
            mech_type = "include"
            cost = 1
            domain = stripped.split(":", 1)[1]
            value = domain
            # Provider lookup
            # On label boundaries, as spf_execution_engine._match_vendor
            # does: a substring test gave sendgrid.net.attacker.test
            # SendGrid's badge (#347).
            _dom = domain.lower().rstrip(".")
            for pattern, name in _SPF_PROVIDER_MAP.items():
                if _dom == pattern or _dom.endswith("." + pattern):
                    provider = name
                    break
            if not provider:
                provider = "Unknown service"
        elif p_lower.startswith("ip4:"):
            mech_type = "ip4"
            value = stripped.split(":", 1)[1]
        elif p_lower.startswith("ip6:"):
            mech_type = "ip6"
            value = stripped.split(":", 1)[1]
        elif p_lower.startswith("redirect="):
            mech_type = "redirect"
            cost = 1
            value = stripped.split("=", 1)[1]
        elif p_lower.startswith("exists:"):
            mech_type = "exists"
            cost = 1
            value = stripped.split(":", 1)[1]
        elif p_lower == "a" or p_lower.startswith("a:") or p_lower.startswith("a/"):
            mech_type = "a"
            cost = 1
        elif p_lower == "mx" or p_lower.startswith("mx:") or p_lower.startswith("mx/"):
            mech_type = "mx"
            cost = 1
        elif p_lower.startswith("ptr"):
            mech_type = "ptr"
            cost = 1
            has_ptr = True
        elif p_lower == "all":
            # A bare all carries the default qualifier + (RFC 7208 section
            # 4.6.2), so it is +all.
            all_mechanism = part
            continue
        else:
            mech_type = "other"

        mechanisms.append({
            "raw": part,
            "type": mech_type,
            "value": value,
            "cost": cost,
            "provider": provider,
        })

    # All-mechanism analysis
    all_explanation = ""
    all_severity = "info"
    _all_norm = None
    if all_mechanism:
        _all_norm = all_mechanism.lower()
        if _all_norm == "all":
            _all_norm = "+all"
        all_explanation = _ALL_EXPLANATIONS.get(_all_norm,
                                                 f"Unknown all mechanism: {all_mechanism}")
        if all_mechanism.lower() == "all":
            all_explanation = ("A bare all has the default qualifier +, so it is +all. "
                               + all_explanation)
        if _all_norm == "+all":
            all_severity = "critical"
    elif any(m["type"] == "redirect" for m in mechanisms):
        # RFC 7208 section 6.1: with no all mechanism, redirect= hands the
        # whole evaluation, including the result for unlisted servers, to
        # the target's record.
        target = next(m["value"] for m in mechanisms if m["type"] == "redirect")
        all_explanation = (f"No all mechanism here. The redirect= to {target} hands "
                           "evaluation to that record, and its all mechanism decides "
                           "the result for unlisted servers.")
        all_severity = "info"
    else:
        all_explanation = ("No all mechanism found. Implicit default is ?all (neutral). "
                          "SPF makes no assertion about unauthorized senders.")
        all_severity = "warning"

    # Misconfigurations
    misconfigs = []

    if has_ptr:
        misconfigs.append({
            "level": "warning",
            "title": "Deprecated ptr mechanism",
            "text": "The ptr mechanism is deprecated in RFC 7208. Slow, unreliable, stresses DNS infrastructure. Replace with explicit ip4: or ip6: mechanisms.",
        })

    if _all_norm == "+all":
        misconfigs.append({
            "level": "critical",
            "title": "Open SPF (+all)",
            "text": ("A bare all means +all. " if all_mechanism.lower() == "all" else "")
            + "+all authorizes every server on the internet to send as your domain, so SPF passes for anyone.",
        })

    # Check for broad IP ranges
    for mech in mechanisms:
        if mech["type"] in ("ip4", "ip6") and "/" in mech["value"]:
            cidr = mech["value"].split("/")[-1]
            try:
                prefix = int(cidr)
                if mech["type"] == "ip4" and is_broad_range("ip4", prefix):
                    hosts = 2 ** (32 - prefix)
                    misconfigs.append({
                        "level": "warning",
                        "title": f"Broad IP range: {mech['value']}",
                        "text": f"This range authorizes {hosts:,} addresses. Verify this is intentional.",
                    })
                elif mech["type"] == "ip6" and is_broad_range("ip6", prefix):
                    misconfigs.append({
                        "level": "warning",
                        "title": f"Broad IPv6 range: {mech['value']}",
                        "text": "This range is very broad. Verify this is intentional.",
                    })
            except ValueError:
                pass

    # Record length
    if len(record) > 450:
        misconfigs.append({
            "level": "info",
            "title": "Long SPF record",
            "text": f"Record is {len(record)} characters. Long records may cause issues with DNS UDP packet size limits.",
        })

    # Optimization suggestions
    optimizations = []
    lookup_band = spf_lookup_band(lookups, raw.get("spf_indeterminate"))
    if lookup_band in ("near", "over"):
        optimizations.append(
            f"Your SPF record uses {lookups} of 10 allowed lookups. Audit your includes: "
            f"remove services you no longer use and consolidate senders where possible."
        )

    return {
        "mechanisms": mechanisms,
        "all_mechanism": all_mechanism,
        "all_explanation": all_explanation,
        "all_severity": all_severity,
        "lookup_count": lookups,
        "lookup_truncated": bool(raw.get("lookup_truncated")),
        "lookup_band": lookup_band,
        "misconfigs": misconfigs,
        "optimizations": optimizations,
        "dmarcbis_note": (
            "Under RFC 9989, SPF alignment is evaluated against the MAIL FROM (envelope sender) "
            "identity only, not HELO. SPF pass alone does not guarantee DMARC pass. The MAIL FROM "
            "domain must also align with the From header domain."
        ),
    }


# ============================================================
# DKIM
# ============================================================

# ------------------------------------------------------------
# DKIM: three outcomes, deliberately kept apart
# ------------------------------------------------------------
#
# RFC 6376 section 3.6.1: "An empty value means that this public key has been
# revoked." That is how a key is retired, not how one breaks. The record is
# left in place on purpose so a receiver meeting a delayed or replayed message
# gets an explicit revocation rather than a missing record, and grading it as a
# failure of the domain tells an operator to fix something they did correctly.
#
# Nothing found is a separate state again. DNS offers no way to enumerate the
# names under _domainkey; a selector is chosen by the sending service and is
# learned from the s= tag of a signed message. A probe that finds no live key
# has established only that the names it guessed did not resolve, so this card
# reports what it could not confirm rather than asserting an absence.

_DKIM_NOT_ENUMERABLE = (
    "DKIM selectors cannot be enumerated from DNS: the name is chosen by the "
    "sending service, so a probe can only look up names it already guessed."
)

# The two things that actually settle it, in the order a reader can act on them.
_DKIM_HOW_TO_SETTLE = (
    {
        "type": "info",
        "text": "Re-run the audit at dns-audit.com with the selector entered for a direct lookup",
    },
    {
        "type": "info",
        "text": (
            "The selector is the s= value in the DKIM-Signature or "
            "Authentication-Results header of any message this domain sent"
        ),
    },
)


def _split_dkim_selectors(found: List[Dict]) -> Tuple[List[Dict], List[Dict]]:
    """Split discovered selectors into live keys and revoked (empty p=) ones.

    Called before anything counts or grades keys, so "3 selectors found"
    cannot turn out to mean three retired ones. A key reserved for signing
    TLS reports (s=tlsrpt, RFC 8460 section 3) is in neither list: it is not
    a mail key, so it is not counted, graded or held against the domain.
    """
    live: List[Dict] = []
    revoked: List[Dict] = []
    for sel in found or []:
        if dkim_reserved_for_tls_reports(sel.get("record", "") or ""):
            continue
        analysis = analyze_dkim_key_strength(sel.get("record", "") or "")
        (revoked if analysis.get("reason") == "revoked" else live).append(sel)
    return live, revoked


def _usable_dkim_selectors(found: List[Dict]) -> List[Dict]:
    """The selectors whose key a receiver can verify a signature against.

    What every block outside the DKIM card counts as working DKIM (resilience,
    the DMARC evaluation, the alignment cross-check, the summary). A live key
    the card fails (it does not decode, it is under 1024 bits, or the record
    makes receivers ignore it: dkim_formatter.dkim_key_usable) is published
    and is no path to a DKIM pass. A selector carried without its record was
    not read here, so nothing is held against it.
    """
    live, _revoked = _split_dkim_selectors(found)
    return [sel for sel in live
            if not sel.get("record") or dkim_key_usable(sel["record"])]


def _dkim_retired_detail(selectors: List[Dict], business_risk) -> List[Dict]:
    """One info line per retired selector, with the revocation callout once.

    Info rather than error: the callout distinguishes a revocation from an
    undecodable key, which is a different problem with different advice.
    """
    details = []
    for i, sel in enumerate(selectors):
        detail = {
            "type": "info",
            "text": (
                f"{sel.get('selector', 'unknown')}: retired key "
                f"(empty p=, revoked per RFC 6376 section 3.6.1)"
            ),
        }
        if i == 0 and business_risk:
            detail["business_risk"] = business_risk
        details.append(detail)
    return details


def transform_dkim(raw: Dict, domain: str, has_mx: bool = True, non_mail: bool = False) -> Dict:
    """The DKIM card, plus any selector CNAME that leads nowhere.

    A CNAME into a domain nobody has registered outranks every other DKIM
    outcome, a no-mail domain included: whoever registers that domain can
    publish a key there and sign mail that passes DKIM, and so DMARC, as
    this domain. Stale targets in a live zone are info lines only.
    """
    card = _transform_dkim_card(raw, domain, has_mx=has_mx, non_mail=non_mail)
    dangling = (raw or {}).get("dangling_selectors") or []
    if not dangling:
        return card
    card["dangling_selectors"] = dangling
    unregistered = [d for d in dangling if d.get("status") == "unregistered"]
    if unregistered and card.get("status") != "fail":
        card["status"] = "fail"
        card.pop("pill_label", None)
        card["verdict"] = (
            f"DKIM selector {unregistered[0]['selector']} points at an unregistered domain"
            if len(unregistered) == 1 else
            f"{len(unregistered)} DKIM selectors point at unregistered domains")
    have = {d.get("text") for d in card.get("details") or []}
    for issue in raw.get("issues") or []:
        if issue.get("issue", "").startswith("DKIM selector points at"):
            detail = _issue_to_detail(issue)
            if detail["text"] not in have:
                card.setdefault("details", []).append(detail)
    return card


def _transform_dkim_card(raw: Dict, domain: str, has_mx: bool = True, non_mail: bool = False) -> Dict:
    """Only a positive non-mail declaration (RFC 7505 null MX, or a null ``v=spf1 -all`` SPF record) waives this check. Absent MX alone does not: send-only subdomains have no MX and still send real mail.

    Grades a live key. Reports retired keys as correctly retired. Reports
    finding nothing as not confirmed rather than as absent. See the comment
    above _DKIM_NOT_ENUMERABLE for why the last two are not the same state.
    """
    # Lazy import avoids the audit_engine ↔ result_transformer cycle.
    from audit_engine import BUSINESS_RISK

    # The selector lookup never completed. "Selector 'x' not found. Verify the
    # selector name is correct." would be advice about a name the audit could
    # not read, and it sends the operator to check a setting that is fine.
    if raw.get("status") == "unavailable":
        return _lookup_unavailable_card("DKIM", raw, "DKIM public key")

    found = raw.get("found_selectors", [])
    tested = raw.get("tested_count", 0)
    # tested_count is 1 whenever the user supplied a selector, and that name
    # was the one they typed, not a "common" one this audit guessed.
    _sel_count = f"{tested} selector" + ("" if tested == 1 else "s")
    _user_supplied = bool(raw.get("selector_queried"))
    _common = "" if _user_supplied else "common "
    live, revoked = _split_dkim_selectors(found)

    if not live:
        # No live key. Only a positive non-mail declaration (null MX or null
        # SPF) makes that expected. Absent MX alone is not one.
        if non_mail:
            return {
                "name": "DKIM",
                "status": "pass",
                "pill_label": PILL_NOT_APPLICABLE,
                "verdict": "Not applicable (non-mail domain)",
                "record": None,
                "configured": False,
                "explanation": (
                    "This domain declares that it does not send email (RFC 7505 null MX "
                    "or a null SPF record). DKIM signing is not applicable."
                ),
                "details": [
                    {"type": "info", "text": "Null MX or null SPF published: the domain declares it does not handle email"},
                    {"type": "info", "text": "DKIM is only relevant for domains that send email"},
                ],
                "fix": None,
                "fix_records": None,
                "deliverability": None,
            }

        # User provided a specific selector that wasn't found. The operator
        # asserted that name, so an empty answer at it is a finding about the
        # name rather than the unconfirmed state below.
        selector_not_found = raw.get("selector_not_found")
        if selector_not_found:
            _details = [
                {
                    "type": "error",
                    "text": f"No TXT record at {_e(selector_not_found)}._domainkey.{_e(domain)}",
                    "business_risk": BUSINESS_RISK.get("DKIM_SELECTOR_NOT_FOUND"),
                },
                {"type": "info", "text": "Check your email provider's admin console for the correct selector name"},
            ]
            for issue in raw.get("issues", []):
                _details.append(_issue_to_detail(issue))
            return {
                "name": "DKIM",
                "status": "fail",
                "pill_label": "Not found",
                "verdict": f"Selector '{selector_not_found}' not found",
                "record": None,
                "configured": False,
                "explanation": (
                    f"No DKIM public key was found at "
                    f"<strong>{_e(selector_not_found)}._domainkey.{_e(domain)}</strong>. "
                    f"Verify the selector name is correct. You can find your DKIM "
                    f"selector in the DKIM-Signature header of a sent message (the s= value)."
                ),
                "details": _details,
                "fix": (
                    f"Verify that DKIM is enabled in your email provider's settings and that the public key "
                    f"TXT record is published at <strong>{_e(selector_not_found)}._domainkey.{_e(domain)}</strong>."
                ),
                "fix_records": None,
                "deliverability": None,
            }

        # The operator named a selector, a TXT record exists at it, and none
        # of it carries p=. RFC 6376 section 3.6.1 makes p= required, so a
        # DKIM record without it is a published, broken key. A TXT that is
        # not a DKIM record at all is reported as what it is. Either way the
        # generic "probe could not confirm, re-run with the selector" text
        # below contradicted what the user did.
        _no_key = raw.get("selector_no_key")
        if _no_key and not revoked:
            _sel = _no_key.get("selector", "")
            _name = f"{_sel}._domainkey.{domain}"
            _recs = [r for r in (_no_key.get("records") or []) if r is not None]
            _dkim_like = any(
                re.match(r"\s*v\s*=\s*DKIM1\b", r, re.I)
                or re.search(r"(?:^|;)\s*(?:k|h|t|s|n|g)\s*=", r, re.I)
                for r in _recs)
            _nk_details: List[Dict[str, Any]] = [{
                "type": "error",
                "text": (f"Selector '{_e(_sel)}' is published but has no p= tag, so receivers "
                         "cannot verify any signature" if _dkim_like
                         else f"The TXT record at {_e(_name)} is not a DKIM key record"),
                "business_risk": BUSINESS_RISK.get("DKIM_SELECTOR_NOT_FOUND"),
            }]
            for _r in _recs[:3]:
                _nk_details.append({"type": "info", "text": f"Found at {_e(_name)}: {_e(_r)}"})
            for issue in raw.get("issues", []):
                _nk_details.append(_issue_to_detail(issue))
            return {
                "name": "DKIM",
                "status": "fail",
                "pill_label": PILL_FAIL,
                "verdict": (f"Selector '{_sel}' has no public key (p= missing)" if _dkim_like
                            else f"Selector '{_sel}' holds a TXT record that is not DKIM"),
                "record": _recs[0] if _recs else None,
                "configured": True,
                "explanation": (
                    (f"A TXT record is published at <strong>{_e(_name)}</strong>, but it has no "
                     "<strong>p=</strong> tag. "
                     "<a href=\"https://datatracker.ietf.org/doc/html/rfc6376#section-3.6.1\" "
                     "target=\"_blank\" rel=\"noopener\">RFC 6376 section 3.6.1</a> makes p= "
                     "required: it carries the public key. Without it, every signature made with "
                     "this selector fails verification. An empty p= would mean a retired key; a "
                     "missing one means the record is broken.")
                    if _dkim_like else
                    (f"The TXT record at <strong>{_e(_name)}</strong> is not a DKIM key record: "
                     "it is some other kind of record, with no DKIM public key in it. Receivers "
                     "looking up this selector find no "
                     "key, so every signature made with it fails verification.")
                ),
                "details": _nk_details,
                "fix": (
                    f"Republish the public key at <strong>{_e(_name)}</strong> exactly as your email "
                    "provider gives it, including the <strong>p=</strong> value. Most providers "
                    "show the full record in their DKIM settings."
                ),
                "fix_records": None,
                "deliverability": None,
            }

        # The operator named a selector and it resolved, revoked. Nothing was
        # probed and nothing was guessed, so the hedging below would be false
        # in both directions: this audit did settle the question for the name
        # it was given, and the answer is that the key is gone. The record is
        # still correctly published, so this is not a fail; the finding is the
        # gap between what the operator asserted and what is live.
        _queried = raw.get("selector_queried")
        if revoked and _queried:
            _sel = revoked[0].get("selector", _queried)
            _q_details = _dkim_retired_detail(revoked, BUSINESS_RISK.get("DKIM_REVOKED_KEY"))
            _q_details.append({
                "type": "warning",
                "text": (
                    f"Any message signed with s={_sel} fails DKIM at every receiver, "
                    "because there is no key to verify it against"
                ),
            })
            _q_details.append(dict(_DKIM_HOW_TO_SETTLE[1]))
            for issue in raw.get("issues", []):
                _q_details.append(_issue_to_detail(issue))
            return {
                "name": "DKIM",
                "status": "warn",
                "pill_label": "Retired",
                "verdict": f"Selector '{_sel}' is published but retired",
                "record": None,
                "configured": True,
                "explanation": (
                    f"<strong>{_e(_sel)}._domainkey.{_e(domain)}</strong> exists and "
                    "publishes an empty <strong>p=</strong>, which per "
                    "<a href=\"https://datatracker.ietf.org/doc/html/rfc6376#section-3.6.1\" "
                    "target=\"_blank\" rel=\"noopener\">RFC 6376 section 3.6.1</a> means the "
                    "key has been revoked. Publishing the record this way is the correct "
                    "way to retire a key, so nothing is misconfigured in DNS. It does mean "
                    "this selector signs nothing. If your mail server still signs with it, "
                    "those signatures fail everywhere."
                ),
                "details": _q_details,
                "fix": (
                    f"Check which selector your mail server actually signs with, using the "
                    f"s= value in the DKIM-Signature header of a message you sent. If it is "
                    f"still <strong>{_e(_sel)}</strong>, the key was revoked and needs to be "
                    f"republished or the server pointed at the live selector. If it is a "
                    f"different name, re-run this audit with that name."
                ),
                "fix_records": None,
                # The one key this audit read is revoked: the checklist and
                # the summary must not count the card as working DKIM, and the
                # plan row says what the card says.
                "no_live_key": True,
                "plan_head": "The selector you named is retired and signs nothing.",
                "dkim_deep": _build_dkim_key_analysis(raw),
                "deliverability": None,
            }

        # Outcome B: retired keys and nothing live. Neither a pass nor a
        # finding, so it drops out of the pass/warn/fail tallies rather than
        # padding one of them with something the domain did right.
        if revoked:
            _n = len(revoked)
            _plural = "s" if _n != 1 else ""
            _names = _join_names([s.get("selector", "unknown") for s in revoked])
            _retired_details = _dkim_retired_detail(revoked, BUSINESS_RISK.get("DKIM_REVOKED_KEY"))
            _retired_details.append(
                {"type": "info", "text": f"Checked {_sel_count}, no live public key found"}
            )
            _retired_details.append({"type": "info", "text": _DKIM_NOT_ENUMERABLE})
            # Surfaced here as well as in the graded outcome. Discovery cut
            # short by its own deadline searched fewer names than it meant to,
            # and "no live key found" reads differently when the sweep did not
            # finish. The resilience section says so; this card said nothing.
            if raw.get("timeout_note"):
                _retired_details.append({"type": "warning", "text": raw["timeout_note"]})
            _retired_details.extend(dict(d) for d in _DKIM_HOW_TO_SETTLE)
            for issue in raw.get("issues", []):
                _retired_details.append(_issue_to_detail(issue))
            return {
                "name": "DKIM",
                "status": "unavailable",
                "pill_label": "Not confirmed",
                "verdict": (
                    f"{_n} retired selector{_plural} published, no live key found by probing"
                ),
                "record": None,
                "configured": True,
                "explanation": (
                    f"This domain publishes <strong>{_n}</strong> DKIM selector{_plural} "
                    f"({_e(_names)}) whose <strong>p=</strong> tag is empty. Per "
                    "<a href=\"https://datatracker.ietf.org/doc/html/rfc6376#section-3.6.1\" "
                    "target=\"_blank\" rel=\"noopener\">RFC 6376 section 3.6.1</a> an empty "
                    "p= means the key has been revoked, and this is how a retired key is "
                    "meant to look: the record stays published so a receiver meeting a "
                    "delayed or replayed message gets an explicit revocation instead of a "
                    "missing record. Nothing here is misconfigured. This audit found no "
                    "live key, but DKIM selectors cannot be enumerated from DNS, so it "
                    "cannot say whether this domain signs mail under a selector it did "
                    "not guess."
                ),
                "details": _retired_details,
                "fix": None,
                "fix_records": None,
                "unavailable_kind": "not_enumerable",
                "dkim_deep": _build_dkim_key_analysis(raw),
                "deliverability": None,
            }

        # Outcome C: nothing found. Same reasoning, without the retired keys.
        #
        # A truncated probe (the discovery deadline hit mid-sweep, usually
        # DKIM worker starvation under concurrent audits, not slow DNS) is not
        # the same as a completed sweep that found nothing: selectors the
        # probe never reached might still hold a key. The same domain audited
        # alone can find that key; audited alongside seven others it gets
        # this card instead, and the card must say why rather than reading
        # like a considered "nothing here".
        discovery_truncated = bool(raw.get("timed_out"))
        # The sweep stopped because the domain's nameservers stopped
        # answering, not because the clock ran out.
        # Or because they answered the lookups with an error (SERVFAIL):
        # nothing was learned from those either.
        queries_failed = raw.get("stopped_reason") == "queries_failed"
        queries_dropped = queries_failed or raw.get("stopped_reason") == "queries_dropped"
        # A wildcard that answers every selector name with a key: the sweep
        # was not run, so "looked up 0 names and found no key" is not what
        # happened.
        _wildcard = bool(raw.get("wildcard_detected")) and not discovery_truncated
        _unanswered = raw.get("unanswered_count", 0)
        _unknown_details = [
            {
                "type": "warning" if discovery_truncated else "info",
                "text": (
                    f"Selector discovery did not finish: {_unanswered} lookup"
                    f"{'' if _unanswered == 1 else 's'} came back as an error from the "
                    f"domain's nameservers, and {tested} got an answer"
                ) if queries_failed else (
                    f"Selector discovery did not finish: {_unanswered} lookup"
                    f"{'' if _unanswered == 1 else 's'} got no answer from the "
                    f"domain's nameservers, and {_sel_count} did"
                ) if queries_dropped else (
                    "Selector names were not looked up, because a wildcard record "
                    "would answer every one of them"
                ) if _wildcard else (
                    f"Selector discovery did not finish: checked {_sel_count} "
                    "before running out of time"
                ) if discovery_truncated else (
                    f"Checked {tested} {_common}selector{'' if tested == 1 else 's'}, "
                    "no public key found"
                ),
            },
            {"type": "info", "text": _DKIM_NOT_ENUMERABLE},
        ]
        _unknown_details.extend(dict(d) for d in _DKIM_HOW_TO_SETTLE)
        # A key reserved for TLS reports was found but is not a mail key, so
        # "no public key found" alone would contradict what the zone shows.
        for _tls_sel in [sel.get("selector", "unknown") for sel in found
                         if dkim_reserved_for_tls_reports(sel.get("record", "") or "")]:
            _unknown_details.insert(1, {
                "type": "info",
                "text": (f"{_tls_sel}: key reserved for signing TLS reports (s=tlsrpt, "
                         "RFC 8460), so receivers checking mail skip it. It is not a mail key."),
            })
        for issue in raw.get("issues", []):
            _unknown_details.append(_issue_to_detail(issue))
        if discovery_truncated:
            _why_stopped = (
                "This domain's nameservers answered selector lookups with an error "
                "(SERVFAIL), which tells the audit nothing about the names it asked "
                "for, so the audit stopped probing"
            ) if queries_failed else (
                "This domain's nameservers stopped answering selector lookups, "
                "which some servers do when many arrive at once, so the audit "
                "stopped probing"
            ) if queries_dropped else (
                f"This audit's selector probe ran out of time after checking {_sel_count}"
            )
            explanation = (
                "DKIM (<a href=\"https://datatracker.ietf.org/doc/html/rfc6376\" "
                "target=\"_blank\" rel=\"noopener\">RFC 6376</a>) attaches a "
                "cryptographic signature to each outgoing message, letting receivers "
                "verify that it was not altered and came from an authorized sender. "
                + _why_stopped +
                ", so this is an incomplete search, not a completed one that "
                "found nothing. A re-run, especially at a quieter time, may reach a "
                "selector this one did not. Two things settle it directly: re-run the "
                "audit at dns-audit.com with the selector entered for a direct lookup, "
                "or read the s= value from the "
                "DKIM-Signature or Authentication-Results header of a message this "
                "domain sent."
            )
        else:
            _looked_up = (
                "This audit looked up the selector you supplied and found no public "
                "key at it. "
            ) if _user_supplied else (
                "This audit did not look up selector names: a wildcard DNS record on "
                "this domain answers every name under _domainkey with a key, so a "
                "guessed name that answers proves nothing. "
            ) if _wildcard else (
                f"This audit looked up {tested} common selector "
                f"name{'' if tested == 1 else 's'} and found no public key at "
                f"{'it' if tested == 1 else 'any of them'}. "
            )
            explanation = (
                "DKIM (<a href=\"https://datatracker.ietf.org/doc/html/rfc6376\" "
                "target=\"_blank\" rel=\"noopener\">RFC 6376</a>) attaches a "
                "cryptographic signature to each outgoing message, letting receivers "
                "verify that it was not altered and came from an authorized sender. "
                + _looked_up +
                "That is not the same as this domain having "
                "no DKIM: the name is chosen by the sending service and cannot be "
                "enumerated from DNS, so nothing here says whether the domain signs "
                "its mail. Two things settle it: re-run the audit at dns-audit.com with "
                "the selector entered for a direct lookup, or read the s= value from the "
                "DKIM-Signature or "
                "Authentication-Results header of a message this domain sent."
            )
        return {
            "name": "DKIM",
            "status": "unavailable",
            "pill_label": "Not confirmed",
            "verdict": (
                "DKIM discovery did not finish" if discovery_truncated
                else "DKIM could not be confirmed by probing"
            ),
            "record": None,
            "configured": False,
            "explanation": explanation,
            "details": _unknown_details,
            "fix": None,
            "fix_records": None,
            "unavailable_kind": "not_enumerable",
            # Why the probe settled nothing, when it is not simply that the
            # names it tried hold no key: "incomplete" (out of time, or the
            # lookups went unanswered or failed) or "wildcard".
            "discovery": ("incomplete" if discovery_truncated
                          else "wildcard" if _wildcard else None),
            "deliverability": None,
        }

    # Outcome A: at least one live key. Graded on the live keys; retired ones
    # are listed for the reader and count toward nothing.
    details = []
    vendor_names = set()
    weak_keys: List[Tuple[str, int]] = []
    # RSA keys under 1024 bits. Not weak: RFC 8301 section 3.2 forbids
    # receivers from accepting their signatures, so they fail today.
    too_small_keys: List[Tuple[str, int]] = []
    # Every key that failed to yield a size, whatever the reason. The three
    # reasons are distinguished in the detail line and the callout below.
    invalid_keys = []
    test_mode_keys = []
    sha1_only_keys = []
    # Doc 94: key record settings that leave a key receivers cannot use.
    duplicate_tag_keys = []
    bad_version_keys = []
    version_order_keys = []
    unknown_type_keys = []
    no_email_keys = []
    # RSA keys over 4096 bits (RFC 8301 section 3.2: verifiers only MAY
    # validate them), bare RSAPublicKey keys some verifiers cannot read, and
    # Ed25519 keys in the SPKI wrapper with the raw key to publish instead.
    oversized_keys: List[Tuple[str, int]] = []
    pkcs1_keys = []
    ed25519_wrapped_keys: List[Tuple[str, str]] = []
    # Keys reserved for signing TLS reports: listed, never graded.
    tlsrpt_keys = [sel.get("selector", "unknown") for sel in found
                   if dkim_reserved_for_tls_reports(sel.get("record", "") or "")]
    risks_called_out = set()
    for sel in found:
        if dkim_reserved_for_tls_reports(sel.get("record", "") or ""):
            continue
        selector = sel.get("selector", "unknown")
        sel_record = sel.get("record", "")
        # One rule with the key table and the vendor panel (_key_provider):
        # the sender map first, then Sendermap's catalog. selector1 and
        # selector2 need Microsoft's CNAME, and a generic name needs the
        # tag. "Generic" is not a sender.
        vendor = _key_provider(sel, raw)

        # Analyze key strength
        key_analysis: Any = analyze_dkim_key_strength(sel_record)
        bits = key_analysis.get("key_bits", 0)
        strength = key_analysis.get("status", "unknown")

        vendor_str = f" ({vendor})" if vendor else ""
        # A retired key says who signed once, not who sends now.
        if vendor and key_analysis.get("reason") != "revoked":
            vendor_names.add(vendor)

        # A revoked selector alongside a live one is a key that was rotated
        # away from, which is the rotation advice working, not a defect.
        if key_analysis.get("reason") == "revoked":
            details.extend(
                _dkim_retired_detail(
                    [sel],
                    BUSINESS_RISK.get("DKIM_REVOKED_KEY")
                    if "DKIM_REVOKED_KEY" not in risks_called_out else None,
                )
            )
            risks_called_out.add("DKIM_REVOKED_KEY")
            continue

        _strength_at = len(details)
        if strength == "invalid":
            invalid_detail: Dict[str, Any] = {
                "type": "error",
                "text": f"{selector}: {key_analysis.get('warning') or 'invalid key'}{vendor_str}",
            }
            # "invalid" covers two remaining conditions and neither is a
            # revocation. Attaching one callout to both put "the key does not
            # parse" next to a record that publishes no key at all, and the
            # reader had no way to tell which had happened.
            risk_key = {
                "undecodable": "DKIM_UNDECODABLE_KEY",
                "no_key": "DKIM_NO_KEY",
            }.get(key_analysis.get("reason"))
            # One callout per distinct condition, not one per selector: two
            # undecodable keys do not need the same paragraph twice, but an
            # undecodable key and an empty record are different problems.
            if risk_key and risk_key not in risks_called_out:
                invalid_detail["business_risk"] = BUSINESS_RISK.get(risk_key)
                risks_called_out.add(risk_key)
            details.append(invalid_detail)
            invalid_keys.append(selector)
            if key_analysis.get("raw_key"):
                ed25519_wrapped_keys.append((selector, key_analysis["raw_key"]))
        elif strength == "weak" and bits and bits < 1024:
            # RFC 8301 section 3.2: verifiers MUST NOT treat a signature from
            # an RSA key under 1024 bits as valid, so this one fails today.
            # Red, like the other key no receiver may accept (h=sha1).
            details.append({
                "type": "error",
                "text": (f"{selector}: {bits}-bit {key_analysis.get('key_type', 'RSA')} "
                         f"key{f' ({vendor})' if vendor else ''}. {SUB1024_KEY}"),
            })
            too_small_keys.append((selector, bits))
        elif strength == "weak":
            weak_detail: Dict[str, Any] = {
                "type": "warning",
                "text": f"{selector}: {bits}-bit {key_analysis.get('key_type', 'RSA')} key ({f'{vendor}, ' if vendor else ''}upgrade recommended)",
            }
            # Only attach business_risk to the first weak-key detail to avoid
            # repeating the same callout once per selector.
            if not weak_keys:
                weak_detail["business_risk"] = BUSINESS_RISK.get("DKIM_WEAK_KEY")
            details.append(weak_detail)
            weak_keys.append((selector, bits))
        elif strength == "strong" and key_analysis.get("key_type") == "RSA" and bits > MAX_RSA_VERIFY_BITS:
            details.append({
                "type": "warning",
                "text": (f"{selector}: {bits}-bit RSA key{vendor_str}. Some receivers cannot "
                         f"verify keys above {MAX_RSA_VERIFY_BITS} bits: RFC 8301 requires them "
                         f"to handle {MAX_RSA_VERIFY_BITS} at most, so signatures made with "
                         "this key can fail there."),
            })
            oversized_keys.append((selector, bits))
        elif strength == "strong":
            details.append({
                "type": "good",
                "text": f"{selector}: {bits}-bit {key_analysis.get('key_type', 'RSA')} key{vendor_str}"
            })
        else:
            details.append({
                "type": "info",
                "text": f"{selector}: key found{vendor_str}"
            })
        if key_analysis.get("key_format") == "pkcs1":
            details.append({
                "type": "warning",
                "text": (f"{selector}: the key is published as a bare RSAPublicKey. RFC 6376 "
                         "allows that form, but some receivers read only the "
                         "SubjectPublicKeyInfo form most providers publish, so signatures "
                         "made with this key can fail there."),
            })
            pkcs1_keys.append(selector)

        # Key record settings that change what a receiver does with the key,
        # all read from one parse of the record (dkim_formatter). Each RFC
        # 6376 reference is to the section that governs it.
        _problems = dkim_record_problems(sel_record)
        _unusable = False
        if _problems["duplicate_tags"]:
            _dups = _problems["duplicate_tags"]
            details.append({
                "type": "error",
                "text": (f"{selector}: the {', '.join(f'{t}=' for t in _dups)} "
                         f"tag{'s appear' if len(_dups) > 1 else ' appears'} more than once. "
                         "RFC 6376 makes the whole record invalid when a tag repeats, so no "
                         "signature made with this key can pass. Keep one of each tag."),
            })
            duplicate_tag_keys.append(selector)
            _unusable = True
        if _problems["bad_version"] is not None:
            _v = _problems["bad_version"]
            details.append({
                "type": "error",
                "text": (f"{selector}: the record says v={_v[:40]}. Receivers accept only "
                         "v=DKIM1, exactly as written"
                         + (", capitals included" if _v.lower() == "dkim1" else "")
                         + ", and discard any other version, so no signature made with this "
                         "key can pass. Set v=DKIM1."),
            })
            bad_version_keys.append(selector)
            _unusable = True
        elif _problems["version_not_first"]:
            details.append({
                "type": "warning",
                "text": (f"{selector}: v=DKIM1 is not the first tag. RFC 6376 requires it "
                         "first, and some receivers will reject the key, so signatures made "
                         "with it can fail there. Move v=DKIM1 to the start of the record."),
            })
            version_order_keys.append(selector)
        if _problems["unknown_key_type"] is not None:
            details.append({
                "type": "error",
                "text": (f"{selector}: k={_problems['unknown_key_type'][:40]} is not a key type "
                         "receivers know. RFC 6376 tells them to ignore it, so no signature "
                         "made with this key can pass. Use k=rsa or k=ed25519."),
            })
            unknown_type_keys.append(selector)
            _unusable = True
        if _problems["excludes_email"] is not None:
            details.append({
                "type": "error",
                "text": (f"{selector}: s={_problems['excludes_email'][:40]} limits the key to "
                         "services other than email. RFC 6376 tells receivers checking mail to "
                         "ignore it, so no signature made with this key can pass. Set s=email "
                         "or remove the s= tag."),
            })
            no_email_keys.append(selector)
            _unusable = True
        # t=y: RFC 6376 section 3.6.1 lets receivers treat the mail as
        # unsigned. h= without sha256: RFC 8301 forbids accepting SHA-1, so
        # nothing signed with the key can pass.
        if _problems["test_mode"]:
            details.append({
                "type": "warning",
                "text": (f"{selector}: test mode is on (t=y), so receivers may treat mail "
                         "signed with this key as unsigned. Remove t=y once signing works."),
            })
            test_mode_keys.append(selector)
        if _problems["hashes"] is not None:
            details.append({
                "type": "error",
                "text": (f"{selector}: the key accepts only h={_problems['hashes'].lower()} signatures. "
                         "RFC 8301 forbids receivers from accepting SHA-1, so no signature "
                         "made with this key can pass. Set h=sha256 or remove the h= tag."),
            })
            sha1_only_keys.append(selector)
            _unusable = True
        # A key receivers discard or ignore is not a healthy key, whatever its
        # size. The size line said "2048-bit RSA key" in green beside it.
        if _unusable and details[_strength_at]["type"] == "good":
            details[_strength_at]["type"] = "info"

    # One joined string, not one record block per selector: the generic
    # record-block renderer (app.js's renderCheckBody) takes a single
    # string per check, and a second render path just for DKIM was more
    # than this fix needed. Each line is prefixed with its selector so the
    # copied text is still usable, since a bare TXT value does not say
    # where to publish it.
    _live_records = "\n".join(
        f"{sel.get('selector', 'unknown')}._domainkey: {sel.get('record', '')}"
        for sel in live if sel.get("record")
    )

    for _tls_sel in tlsrpt_keys:
        details.append({
            "type": "info",
            "text": (f"{_tls_sel}: key reserved for signing TLS reports (s=tlsrpt, RFC 8460), "
                     "so receivers checking mail skip it. It is not a mail key and not a fault."),
        })

    details.append({"type": "info", "text": f"Tested {_sel_count}"})

    if raw.get("timeout_note"):
        details.append({"type": "warning", "text": raw["timeout_note"]})

    # Append any issues from the audit engine
    for issue in raw.get("issues", []):
        details.append(_issue_to_detail(issue))

    # Verdict. Counts live keys: a retired selector is not a published key
    # anyone can verify a signature against. Neither is a live key the card
    # fails as unusable, so when none of them works the verdict says so.
    usable = _usable_dkim_selectors(found)
    verdict = f"{len(live)} DKIM public key{'s' if len(live) != 1 else ''} published in DNS"
    if not usable:
        verdict = ("1 DKIM public key published, but receivers cannot use it"
                   if len(live) == 1 else
                   f"{len(live)} DKIM public keys published, but receivers cannot use any of them")

    # Status
    status = "pass"
    if weak_keys or test_mode_keys or version_order_keys or oversized_keys or pkcs1_keys:
        status = "warn"
    if (invalid_keys or sha1_only_keys or duplicate_tag_keys or bad_version_keys
            or unknown_type_keys or no_email_keys or too_small_keys):
        status = "fail"
    # Downgrade status if audit engine found errors or warnings
    if raw.get("syntax_errors") or any(i.get("severity") == "error" for i in raw.get("issues", [])):
        status = "fail"
    elif status == "pass" and any(i.get("severity") == "warning" for i in raw.get("issues", [])):
        status = "warn"

    # Explanation
    explanation = (
        f"Found <strong>{len(live)}</strong> live DKIM public key{'s' if len(live) != 1 else ''} "
        f"published in DNS."
    )
    # "Live" means published and not revoked. A key receivers cannot use is
    # counted there, so the sentence after it says how many work.
    _broken_n = len(live) - len(usable)
    if _broken_n and not usable:
        explanation += (
            " Receivers cannot use it, so no signature made with it can pass."
            if len(live) == 1 else
            " Receivers cannot use any of them, so no signature made with them can pass.")
    elif _broken_n:
        explanation += (
            f" Receivers cannot use {_broken_n} of them, so signatures made with "
            f"{'that key' if _broken_n == 1 else 'those keys'} fail.")
    if revoked:
        explanation += (
            (f" A further {len(revoked)} selectors publish an empty p=, which retires "
             "those keys correctly and is not a fault.")
            if len(revoked) != 1 else
            (" One further selector publishes an empty p=, which retires that key "
             "correctly and is not a fault.")
        )
    if vendor_names:
        explanation += f" Sending providers detected: {', '.join(sorted(vendor_names))}."
    explanation += (
        " Each key is a TXT record at <strong>selector._domainkey.{domain}</strong>. "
        "Receiving servers retrieve this key to verify the DKIM signature on incoming messages "
        "(<a href=\"https://datatracker.ietf.org/doc/html/rfc6376\" target=\"_blank\" rel=\"noopener\">RFC 6376</a>). Note: this audit confirms the public key exists in DNS; "
        "it does not test live message signatures."
    ).format(domain=_e(domain))
    if raw.get("discovery_method") == "spf_intelligent":
        explanation += (" Selectors were chosen from the senders named in SPF, plus "
                        "the fixed selectors common email services use.")

    # Fix
    fix = None
    if raw.get("syntax_errors"):
        fix = _first_fix(raw.get("syntax_errors", []))
    elif ed25519_wrapped_keys:
        fix = " ".join(
            f"Republish <strong>{_e(sel)}</strong> with the raw Ed25519 key, "
            f"<strong>p={_e(raw_key)}</strong>, in place of the SubjectPublicKeyInfo form."
            for sel, raw_key in ed25519_wrapped_keys
        ) + " RFC 8463 publishes the raw 32-byte key, and the other tags stay as they are."
    elif duplicate_tag_keys:
        fix = (
            f"Republish <strong>{_e(', '.join(duplicate_tag_keys))}</strong> with each tag "
            "once. Your email provider's DKIM setup page gives the record to publish."
        )
    elif bad_version_keys:
        fix = (
            f"Set <strong>v=DKIM1</strong> on <strong>{_e(', '.join(bad_version_keys))}</strong>, "
            "or remove the v= tag. Your email provider's DKIM setup page gives the record to publish."
        )
    elif unknown_type_keys:
        fix = (
            f"Republish <strong>{_e(', '.join(unknown_type_keys))}</strong> with "
            "<strong>k=rsa</strong> or <strong>k=ed25519</strong>, matching the key your "
            "provider signs with. Your email provider's DKIM setup page gives the record to publish."
        )
    elif no_email_keys:
        fix = (
            f"Set <strong>s=email</strong> on <strong>{_e(', '.join(no_email_keys))}</strong>, "
            "or remove the s= tag, which allows every service."
        )
    elif sha1_only_keys:
        fix = (
            f"Republish <strong>{_e(', '.join(sha1_only_keys))}</strong> with "
            "<strong>h=sha256</strong>, or without the h= tag, which allows every hash. "
            "Your email provider's DKIM setup page gives the record to publish."
        )
    elif too_small_keys:
        _small = ", ".join(f"{sel} ({bits}-bit)" for sel, bits in too_small_keys)
        fix = (
            f"Replace <strong>{_e(_small)}</strong> with a 2048-bit RSA key. Receivers "
            "reject signatures from RSA keys under 1024 bits (RFC 8301), so mail signed "
            "with " + ("this key" if len(too_small_keys) == 1 else "these keys")
            + " fails DKIM today. Your email provider's DKIM setup page generates the new key."
        )
    elif oversized_keys:
        _big = ", ".join(f"{sel} ({bits}-bit)" for sel, bits in oversized_keys)
        fix = (
            f"Replace <strong>{_e(_big)}</strong> with a 2048-bit RSA key. Receivers only "
            f"have to verify keys up to {MAX_RSA_VERIFY_BITS} bits (RFC 8301), and some do "
            "not go further. Your email provider's DKIM setup page generates the new key."
        )
    elif pkcs1_keys:
        fix = (
            f"Republish <strong>{_e(', '.join(pkcs1_keys))}</strong> in the "
            "SubjectPublicKeyInfo form, the one that starts MIIB or MIIC in base64. "
            "Your email provider's DKIM setup page gives the key in that form."
        )
    elif version_order_keys:
        fix = (
            f"Move <strong>v=DKIM1</strong> to the start of "
            f"<strong>{_e(', '.join(version_order_keys))}</strong>."
        )
    elif test_mode_keys:
        fix = (
            f"Remove <strong>t=y</strong> from <strong>{_e(', '.join(test_mode_keys))}</strong> "
            "once you have confirmed signed mail passes."
        )
    elif weak_keys:
        # Name the sizes actually measured. This said "use 1024-bit keys"
        # whatever the real size was, so a card whose own detail line read
        # "1536-bit RSA key" carried fix text calling it 1024-bit.
        _sized = ", ".join(
            f"{sel} ({bits}-bit)" if bits else sel for sel, bits in weak_keys
        )
        fix = (
            f"The following selectors use RSA keys below the recommended 2048 bits: "
            f"<strong>{_e(_sized)}</strong>. "
            f"Key rotation is provider-specific. Check your email provider's documentation "
            f"for how to generate and publish a new 2048-bit RSA key pair."
        )
    elif raw.get("issues"):
        fix = _first_fix(raw.get("issues", []))

    # Deliverability context
    if status != "pass" and not weak_keys:
        # "A DKIM key is published" printed on failed cards whose keys no
        # receiver can use (SHA-1 only, bad v=, unknown k=, unparseable p=).
        _deliverability = None
    elif too_small_keys:
        _deliverability = SUB1024_KEY
    elif weak_keys:
        _sizes = sorted({bits for _sel, bits in weak_keys if bits})
        _size_text = (
            " and ".join(f"{b}-bit" for b in _sizes) if _sizes else "under 2048-bit"
        )
        _one = len(weak_keys) == 1
        _deliverability = (
            f"{'This' if _one else 'Each'} key ({_size_text}) still verifies today. "
            "Rotate to 2048-bit before receivers stop accepting "
            f"{'it' if _one else 'them'}."
        )
    else:
        _deliverability = (
            "A DKIM key is published. Signed mail gives receivers a domain to attach "
            "reputation to."
        )

    return {
        "name": "DKIM",
        "status": status,
        "verdict": verdict,
        "dkim_test_mode": test_mode_keys,
        "dkim_sha1_only": sha1_only_keys,
        "dkim_duplicate_tags": duplicate_tag_keys,
        "dkim_bad_version": bad_version_keys,
        "dkim_version_not_first": version_order_keys,
        "dkim_unknown_key_type": unknown_type_keys,
        "dkim_excludes_email": no_email_keys,
        "record": _live_records or None,
        # Each live key with its name, for the plan's records. A key reached
        # through a CNAME is published by whoever owns the target.
        "dkim_selectors": [
            {"selector": sel.get("selector", "unknown"), "record": sel.get("record", ""),
             "cname_target": ((sel.get("cname_chain") or [None])[-1] or sel.get("cname_target"))}
            for sel in live if sel.get("record")],
        "configured": True,
        "explanation": explanation,
        "details": details,
        "fix": fix,
        "fix_records": None,  # DKIM keys are generated by email providers, not manually
        "dkim_deep": _build_dkim_key_analysis(raw),
        "deliverability": _deliverability,
    }


# ============================================================
# DKIM Key Strength & Rotation Advisory (Prompt 8)
# ============================================================

def _is_microsoft_dkim_cname(target) -> bool:
    """Microsoft 365 DKIM selectors are CNAMEs into Microsoft's namespace: the
    newer dkim.mail.microsoft, or the older <tenant>.onmicrosoft.com."""
    t = (target or "").rstrip(".").lower()
    return t.endswith(".dkim.mail.microsoft") or t.endswith(".onmicrosoft.com")


def _key_provider(sel: Dict, raw: Dict) -> Optional[str]:
    """Who a DKIM key belongs to, by the same evidence the vendor panel reads,
    so the card, the key table and the panel cannot name different senders
    for one key.

    The sender map first: the DKIM claim at that selector, a CNAME into the
    service's zone before the selector name (raw["map_providers"], set by
    the audit once the map has run). Then, for a key the audit's own probe
    found and the map did not, Sendermap's catalog: the CNAME chain, then
    the selector name, with the vendor the discovery tagged from SPF or MX
    standing in for the services those records show.
    """
    selector = (sel.get("selector") or "").lower()
    by_map = (raw.get("map_providers") or {}).get(selector)
    if by_map:
        return by_map
    chain = sel.get("cname_chain") or ([sel["cname_target"]] if sel.get("cname_target") else [])
    return dkim_key_provider(selector, chain, sel.get("vendor"))


def _build_dkim_key_analysis(raw: Dict) -> Optional[Dict]:
    """Build DKIM key strength analysis, tag breakdown, provider mapping, rotation guidance."""
    found = raw.get("found_selectors", [])
    if not found:
        return None

    keys = []
    has_weak = False
    has_too_small = False
    has_revoked = False
    has_invalid = False
    has_unusable = False
    all_strong = True

    for sel in found:
        selector = sel.get("selector", "unknown")
        sel_record = sel.get("record", "")
        key_analysis = analyze_dkim_key_strength(sel_record)
        bits = key_analysis.get("key_bits", 0)
        key_type = key_analysis.get("key_type", "RSA")
        strength = key_analysis.get("status", "unknown")

        # Key strength rating.
        #
        # "invalid" is tested first and on its own. It used to fall through the
        # Ed25519 shortcut (green, "modern elliptic curve") or land in the bits
        # == 0 else branch as amber "could not be determined", so one report
        # showed three severities for one key: a FAIL card header, an amber row
        # with a blank Bits column, and "Review key configuration" as the
        # guidance. A key that does not parse fails every signature it makes.
        if strength == "invalid":
            reason = key_analysis.get("reason")
            if reason == "revoked":
                # Neutral, not red. An empty p= is the RFC 6376 section 3.6.1
                # form for a retired key, so the row reports a fact about the
                # selector rather than a defect in it. Red here printed a FAIL
                # colour next to a record the operator published on purpose.
                rating = "neutral"
                rating_label = "Retired. p= is empty, the RFC 6376 revocation form."
            elif reason == "no_key":
                rating = "red"
                rating_label = "No p= tag. This record publishes no key."
            else:
                rating = "red"
                rating_label = (
                    key_analysis.get("warning")
                    or "Key data does not parse. Every signature from this selector fails."
                )
            # An empty p= is a revocation, which is deliberate and already has
            # its own guidance. Only a key that was meant to work and does not
            # belongs in has_invalid, or the advice tells an operator to
            # republish a key they revoked on purpose. It leaves all_strong
            # alone for the same reason: a retired key is not a key that fell
            # short of a standard.
            if reason != "revoked":
                has_invalid = True
                all_strong = False
        elif key_type.lower() == "ed25519":
            rating = "green"
            rating_label = "Ed25519. Not every receiver verifies it, so sign with an RSA key as well."
        elif bits > MAX_RSA_VERIFY_BITS:
            rating = "amber"
            rating_label = (f"Over {MAX_RSA_VERIFY_BITS} bits. Receivers only have to verify keys "
                            f"up to {MAX_RSA_VERIFY_BITS} bits (RFC 8301), so some cannot use it.")
            all_strong = False
        elif bits >= 2048:
            rating = "green"
            rating_label = "Meets current security recommendations."
            if bits >= 4096:
                rating_label = "Exceeds recommendations. Larger keys increase DNS response size."
        elif bits >= 1024:
            rating = "amber"
            rating_label = "Weak by modern standards. NIST deprecated 1024-bit RSA in 2013. Rotate to 2048-bit."
            has_weak = True
            all_strong = False
        elif bits > 0:
            # Not "weak": receivers must not accept its signatures (RFC 8301
            # section 3.2), so the plan says replace, not rotate when convenient.
            rating = "red"
            rating_label = SUB1024_KEY
            has_too_small = True
            all_strong = False
        else:
            rating = "amber"
            rating_label = "Key strength could not be determined."
            all_strong = False

        # A key receivers discard or ignore is red whatever its size, so the
        # table cannot call it strong beside a failed card (Doc 94).
        _problems = dkim_record_problems(sel_record)
        _unusable = None
        if _problems["duplicate_tags"]:
            _unusable = "A tag appears more than once, so the whole record is invalid."
        elif _problems["bad_version"] is not None:
            _unusable = "Wrong version. Receivers discard any record whose v= is not DKIM1."
        elif _problems["unknown_key_type"] is not None:
            _unusable = "Unknown key type. Receivers ignore this key."
            key_type = _problems["unknown_key_type"]
        elif _problems["excludes_email"] is not None:
            _unusable = "Not for email. Receivers checking mail ignore this key."
        elif _problems["hashes"] is not None:
            _unusable = "SHA-1 only. Receivers refuse SHA-1, so every signature fails."
        if _unusable:
            has_unusable = True
        if _unusable and strength != "invalid":
            rating = "red"
            rating_label = _unusable
            all_strong = False
        if (not _unusable and strength != "invalid"
                and key_analysis.get("key_format") == "pkcs1" and rating == "green"):
            rating = "amber"
            rating_label = ("Bare RSAPublicKey form. Some receivers read only the "
                            "SubjectPublicKeyInfo form, so publish that one.")
            all_strong = False
        _tls_reports_key = dkim_reserved_for_tls_reports(sel_record)
        if _tls_reports_key and strength != "invalid":
            # Not a mail key, so neither a strength nor a fault for mail.
            rating = "neutral"
            rating_label = "Reserved for signing TLS reports (s=tlsrpt, RFC 8460). Mail verifiers skip it."

        # Parse DKIM record tags
        dkim_tags = []
        key_revoked = False
        for k, v in parse_dkim_tags(sel_record):
            tag_info: Dict[str, Any] = {"tag": k, "value": v}
            if k == "v":
                tag_info["label"] = "Version"
            elif k == "k":
                tag_info["label"] = "Key type"
            elif k == "p":
                if not v:
                    tag_info["label"] = "Public key (revoked)"
                    tag_info["revoked"] = True
                    has_revoked = True
                    key_revoked = True
                else:
                    tag_info["label"] = "Public key"
                    tag_info["truncated"] = v[:40] + "..." if len(v) > 40 else v
            elif k == "t":
                if v == "y":
                    tag_info["label"] = "Test mode"
                elif v == "s":
                    tag_info["label"] = "Strict domain"
                else:
                    tag_info["label"] = f"Flag: {v}"
            elif k == "h":
                tag_info["label"] = "Hash algorithm"
            elif k == "s":
                tag_info["label"] = "Service type"
            else:
                tag_info["label"] = k

            dkim_tags.append(tag_info)

        # Provider from selector name
        provider = _key_provider(sel, raw)
        if not provider and selector.lower() in ("selector1", "selector2"):
            provider = "Vendor: unknown"

        # Per-key rotation status, derived from the same signals that drive
        # the shared rotation_guidance text below.
        if key_revoked:
            rotation_status = "Revoked"
        elif _tls_reports_key and strength != "invalid":
            rotation_status = "Current"
        elif strength == "invalid" or _unusable or (
                strength == "weak" and 0 < bits < 1024):
            rotation_status = "Replace"
        elif rating in ("red", "amber"):
            rotation_status = "Rotate"
        else:
            rotation_status = "Current"

        keys.append({
            "selector": selector,
            "bits": bits,
            "key_type": key_type,
            "rating": rating,
            "rating_label": rating_label,
            "rotation_status": rotation_status,
            "revoked": key_revoked,
            "invalid": strength == "invalid" and not key_revoked,
            "too_small": strength == "weak" and 0 < bits < 1024,
            "provider": provider,
            "tags": dkim_tags,
        })

    # Rotation guidance
    _has_live = any(not k["revoked"] for k in keys)
    if not _has_live:
        # Every selector found is retired, so there is no key to rotate and
        # nothing to fix. Advice framed as a defect here would be advice about
        # a record the operator published correctly.
        rotation = (
            "Every selector found publishes an empty p=, the RFC 6376 section 3.6.1 "
            "form for a revoked key, so these are retired rather than broken. Nothing "
            "signs with them and no action is needed. This audit found no live key, "
            "but selectors cannot be enumerated from DNS, so it cannot rule one out "
            "either."
        )
    elif all_strong and not has_revoked:
        rotation = "Keys meet standards. Best practice: rotate annually."
    elif all_strong:
        rotation = (
            "Live keys meet standards. Best practice: rotate annually. The retired "
            "selectors carry an empty p= and are correctly published."
        )
    elif has_invalid:
        _broken = [k["selector"] for k in keys if k["rotation_status"] == "Replace"]
        rotation = (
            f"Republish the key for {', '.join(_broken)}. The published p= value does "
            "not parse as a public key, so every signature made with that selector "
            "fails verification at every receiver. A DNS provider that truncates a long "
            "TXT value produces exactly this, so compare the published record against "
            "the key your mail server holds before regenerating anything."
        )
    elif has_unusable:
        _broken = [k["selector"] for k in keys if k["rotation_status"] == "Replace"]
        rotation = (
            f"Republish {', '.join(_broken)} exactly as your email provider gives it. As "
            "published, receivers discard or ignore the record, so every signature made "
            "with that selector fails verification."
        )
    elif has_too_small:
        _small = [k["selector"] for k in keys if k["too_small"]]
        rotation = (
            f"Replace {', '.join(_small)} with a 2048-bit key now. Receivers reject "
            "signatures from RSA keys under 1024 bits (RFC 8301), so mail signed with "
            "that selector fails DKIM today. Steps: 1) Generate a new key pair, "
            "2) Publish the new public key under a new selector, 3) Configure the mail "
            "server to sign with the new selector, 4) Empty the old key's p= to revoke it."
        )
    elif has_weak:
        weak_selectors = [k["selector"] for k in keys
                          if k["rating"] in ("red", "amber") and not k["too_small"]]
        rotation = (
            f"Rotate {', '.join(weak_selectors)} to 2048-bit. Steps: "
            "1) Generate new key pair, 2) Publish new public key under new selector, "
            "3) Configure mail server to sign with new selector, 4) After a few days, once mail "
            "signed with the old key has been delivered, empty its p= to revoke it."
        )
    else:
        rotation = "Review key configuration."

    return {
        "keys": keys,
        "rotation_guidance": rotation,
        "has_weak": has_weak,
        "has_invalid": has_invalid,
        "has_unusable": has_unusable,
    }


# ============================================================
# MX
# ============================================================

def transform_mx(raw: Dict) -> Dict:
    # The MX query never completed. "No MX records exist for this domain" is a
    # claim about the domain, and every other check in this report already
    # distinguishes a failed lookup from an absent record. MX did not, and it
    # is the check the most others are derived from.
    if raw.get("status") == "unavailable":
        return _lookup_unavailable_card("MX Records", raw, "MX records")

    status = _map_status(raw.get("status", "error"))
    records = raw.get("records", [])
    providers = raw.get("providers", [])
    # Distinct hosts, not records: one host at two preferences is one host.
    count = raw.get("host_count", raw.get("record_count", 0))
    _redundant = raw.get("redundant", count >= 2)

    # Null MX (RFC 7505): "0 ." means domain explicitly does not accept email.
    # mx_check strips the trailing dot off the hostname, so the record string
    # is "0 " and never matched a literal comparison here. Read the producer's
    # own boolean instead and render the record as valid zone-file syntax.
    is_null_mx = bool(raw.get("has_null_mx"))
    if is_null_mx:
        return {
            "name": "MX Records",
            "status": "pass",
            "pill_label": PILL_NULL_MX,
            "verdict": "Domain does not accept email (RFC 7505)",
            "record": "0 .",
            "explanation": (
                "This domain publishes a null MX record (<strong>0 .</strong>) per RFC 7505, "
                "which explicitly declares that it does not accept inbound email. "
                "Sending servers will get a clean rejection rather than attempting delivery."
            ),
            "details": [
                {"type": "good", "text": "Null MX record correctly configured"},
                *[_issue_to_detail(i) for i in raw.get("issues", [])],
            ],
            "fix": None,
            "fix_records": None,
        }

    cname_target = raw.get("cname_target")
    if not records and cname_target:
        # The audited name is a CNAME, and a CNAME cannot share its name with
        # an MX record (RFC 1034 section 3.6.2, RFC 2181 section 10.1). A null
        # MX offered at this name could not be published. Mail addressed here
        # follows the CNAME, so the target is where it would go.
        _name = _e(raw.get("domain", ""))
        _target = _e(cname_target)
        return {
            "name": "MX Records",
            "status": "warn",
            "pill_label": "None",
            "verdict": "No MX records found",
            "record": None,
            "explanation": (
                f"No MX records exist for this domain. <strong>{_name}</strong> is a CNAME to "
                f"<strong>{_target}</strong>, so no MX record can be published at this name, and "
                "mail servers delivering here follow the CNAME and use the MX records of the "
                "target. If this domain is not intended to receive email, this is expected."
            ),
            "details": [
                {"type": "info", "text": f"{raw.get('domain', '')} is a CNAME to {cname_target}"},
                *[_issue_to_detail(i) for i in raw.get("issues", [])],
            ],
            "fix": (
                f"To declare that this name does not accept email, publish a null MX record "
                f"(<strong>0 .</strong>, RFC 7505) at <strong>{_target}</strong>, the CNAME "
                f"target, if that name does not accept email either. To publish it at "
                f"<strong>{_name}</strong> instead, replace the CNAME with A or AAAA records first."
            ),
            "fix_records": None,
        }

    if not records:
        return {
            "name": "MX Records",
            "status": "warn",
            "pill_label": "None",
            "verdict": "No MX records found",
            "record": None,
            "explanation": (
                "No MX records exist for this domain. If this domain is not intended to "
                "receive email, this is expected and no action is needed. If the domain "
                "should receive email, MX records tell other mail servers where to deliver "
                "messages addressed to it."
            ),
            "details": [_issue_to_detail(i) for i in raw.get("issues", [])],
            "fix": (
                "If this domain should receive email, add an MX record pointing to your "
                "mail server. If it is not meant to receive email, publish a null MX record "
                "(RFC 7505) to explicitly declare that."
            ),
            "fix_records": [{
                "type": "MX",
                "host": raw.get("domain", ""),
                "value": "0 .",
                "comment": "Null MX (RFC 7505): declares this domain does not accept email",
            }],
        }

    # Verdict: meaningful at a glance
    provider_str = ", ".join(providers) if providers else ""
    if count == 1:
        verdict = f"Single MX host{' (' + provider_str + ')' if provider_str else ''}"
    elif provider_str:
        verdict = provider_str
    else:
        verdict = f"{count} MX hosts configured"

    # Record display (all MX records)
    record = "\n".join(records)

    # A recognised provider is one mx_check's MX_PROVIDERS table matched. It
    # was a second, shorter hardcoded list here, so a domain on Zoho or
    # Fastmail was told its single MX was a single point of failure while a
    # domain on Google was not, for no reason either card explained. Any
    # provider that hands you one hostname is fanning out behind it.
    _is_major_provider = bool(providers)

    # Explanation
    if count >= 2 and _redundant:
        explanation = f"MX records are configured with <strong>{count} hosts</strong> for redundancy."
    elif count >= 2:
        explanation = f"MX records name <strong>{count} hosts</strong>."
    elif _is_major_provider:
        explanation = (
            f"One MX record is configured, hosted by <strong>{_e(providers[0])}</strong>. "
            f"Major providers like {_e(providers[0])} handle redundancy internally across their infrastructure, "
            f"so a single MX hostname does not indicate a single point of failure."
        )
    else:
        explanation = "Only one MX record is configured."
        if raw.get("record_count", 0) > 1:
            explanation = (f"Only one MX host is configured. It is listed in "
                           f"{raw['record_count']} MX records, which adds no redundancy.")
    if providers:
        explanation += f" Provider: {_e(', '.join(providers))}."

    # A "." exchange in any shape but the lone "0 ." (RFC 7505 section 3).
    # mx_check reports it and leaves it out of the per-host rows.
    _null_misconfigured = bool(raw.get("null_mx_misconfigured"))
    _real_hosts = len(raw.get("mx_details", []))
    _null_count = raw.get("null_mx_count") or 1
    if _null_misconfigured:
        verdict = ("Null MX published next to other MX records" if _real_hosts
                   else "More than one null MX record published" if _null_count > 1
                   else "Null MX published with the wrong preference")
        explanation = (
            "A null MX record (<strong>.</strong>, "
            "<a href=\"https://datatracker.ietf.org/doc/html/rfc7505\" target=\"_blank\" "
            "rel=\"noopener\">RFC 7505</a>) declares that a domain accepts no mail. It must "
            "be the only MX record and use preference 0. "
            + ("This domain publishes it beside other MX records, so senders get two "
               "contradicting answers." if _real_hosts
               else f"This domain publishes {_null_count} null MX records, so none of them "
                    "is a valid null MX." if _null_count > 1
               else "This one uses another preference, so it is not a valid null MX.")
        )

    # Details
    details = []
    for mx_detail in raw.get("mx_details", []):
        hostname = mx_detail.get("hostname", "")
        priority = mx_detail.get("priority", 0)
        provider = mx_detail.get("provider", "")
        resolved = mx_detail.get("resolved", False)

        provider_note = f" [{provider}]" if provider else ""
        if mx_detail.get("ip_literal"):
            # Not a host that fails to resolve. mx_check's own issue, added
            # below, says what is wrong with it.
            details.append({"type": "error", "text": f"Priority {priority}: {hostname} is an IP address, not a hostname"})
        elif resolved and mx_detail.get("reachable") is False:
            details.append({"type": "error", "text": (
                f"Priority {priority}: {hostname} resolves only to "
                f"{', '.join(mx_detail.get('unreachable_ips') or [])}, which senders cannot reach")})
        elif resolved and (mx_detail.get("cname") or mx_detail.get("unreachable_ips")):
            # Works, with a warning mx_check raised and the loop below prints.
            details.append({"type": "warning", "text": f"Priority {priority}: {hostname}{provider_note} (resolves, see below)"})
        elif resolved:
            details.append({"type": "good", "text": f"Priority {priority}: {hostname}{provider_note} (resolves)"})
        elif resolved is None and "resolved" in mx_detail:
            # The address lookup did not complete: not checked, not dangling.
            details.append({"type": "info", "text": f"Priority {priority}: {hostname}{provider_note} (address lookup did not complete)"})
        else:
            details.append({"type": "error", "text": f"Priority {priority}: {hostname} does not resolve (dangling MX)"})

    if _null_misconfigured:
        pass
    elif count >= 2 and not _redundant:
        pass
    elif count >= 2:
        details.append({"type": "good", "text": "Multiple MX hosts provide failover redundancy"})
    elif count == 1 and _is_major_provider:
        details.append({"type": "info", "text": f"Single MX hostname, but {providers[0]} handles redundancy internally"})
    # No hardcoded line for the self-hosted single MX. mx_check raises the
    # redundancy issue for exactly that case and it flows through the loop
    # below, so stating it here too printed the same finding twice in slightly
    # different words.

    # Add any issues not already covered
    for issue in raw.get("issues", []):
        text = issue.get("plain_english") or issue.get("issue", "")
        if (issue.get("issue") or "").startswith("Could not resolve MX host"):
            continue  # said on the host's own row above
        if "dangling" not in text.lower() and "single" not in text.lower():
            details.append(_issue_to_detail(issue))

    fix = _first_fix(raw.get("issues", []))

    # Deliverability context
    _deliverability = None
    if count == 1 and not _is_major_provider and not _null_misconfigured:
        _deliverability = (
            "You have only one mail server. If it goes down, incoming emails will queue at "
            "the sender's server for hours or days, and some senders give up after a few retries. "
            "A second MX host provides failover for incoming mail."
        )
    if providers:
        _prov_lower = providers[0].lower() if providers else ""
        if "google" in _prov_lower:
            _deliverability = (_deliverability or "") + (
                " You are using Google Workspace. Check your Postmaster Tools dashboard "
                "(postmaster.google.com) for reputation data and delivery error details."
            )
        elif "microsoft" in _prov_lower or "outlook" in _prov_lower:
            _deliverability = (_deliverability or "") + (
                " You are using Microsoft 365. DKIM signing for a custom domain is not "
                "always on by default. Check it in Microsoft Defender portal > Email & collaboration > Policies & rules > Threat policies > Email authentication settings > DKIM."
            )
    if _deliverability:
        _deliverability = _deliverability.strip()

    return {
        "name": "MX Records",
        "status": status,
        "verdict": verdict,
        "record": record,
        "explanation": explanation,
        "details": details,
        "fix": fix,
        "fix_records": None,
        "ttl_info": format_ttl(raw.get("ttl")),
        "deliverability": _deliverability,
        # For the plan's records: an MTA-STS policy lists these hosts, and
        # the SPF row names the include of the provider they belong to.
        "mx_hosts": [d.get("hostname", "") for d in sorted(
            raw.get("mx_details", []), key=lambda d: d.get("priority", 0)) if d.get("hostname")],
        "providers": providers,
    }


# ============================================================
# MTA-STS
# ============================================================

def _malformed_version_tag_card(name: str, raw: Dict, record: str,
                                consequence: str, fix: str) -> Dict:
    """Card for a record whose version tag misses, so receivers ignore it.

    Reported as a failure rather than an absence. The operator published
    something and can see it in their zone, so "no record found" reads as a
    tool that cannot see their DNS, and they go looking for the wrong problem.
    Naming the record and the exact reason is the whole value here.
    """
    return {
        "name": name,
        "status": "fail",
        "pill_label": "Malformed",
        "verdict": f"{name} record published but ignored by receivers",
        "record": record,
        "configured": True,
        "explanation": (
            f"A TXT record is published, but its version tag does not match "
            f"what the specification requires, so it is discarded before "
            f"anything else in it is read. {consequence}"
        ),
        "details": [_issue_to_detail(i) for i in raw.get("issues", [])],
        "fix": fix,
        "fix_records": None,
    }


def transform_mta_sts(raw: Dict, domain: str, has_mx: bool = True, non_mail: bool = False) -> Dict:
    """Only a positive non-mail declaration (RFC 7505 null MX, or a null ``v=spf1 -all`` SPF record) waives this check. Absent MX alone does not: send-only subdomains have no MX and still send real mail."""
    # The lookup never completed, so "not configured" would be a claim about
    # the domain that this audit did not establish.
    if raw.get("status") == "unavailable":
        card = _lookup_unavailable_card("MTA-STS", raw, "MTA-STS policy record")
        if raw.get("unavailable_reason") == "policy_fetch_incomplete":
            # The TXT record answered; the policy file did not. Say that,
            # not that a DNS query failed.
            _why = raw.get("policy_not_checked_reason") or "the policy fetch did not complete"
            card["record"] = raw.get("txt_record")
            card["explanation"] = (
                f"The MTA-STS record at <strong>_mta-sts.{_e(domain)}</strong> was found, "
                f"but {_e(_why)}, so this audit did not read the policy at "
                f"<strong>https://mta-sts.{_e(domain)}/.well-known/mta-sts.txt</strong>. "
                "The policy decides what senders do, so the card is not graded. This is "
                "not a finding about the domain. Run the audit again to check it."
            )
            card["details"] = [
                {"type": "info", "text": f"Record found at _mta-sts.{_e(domain)}"},
                {"type": "info", "text": "The policy file was not read, so it was not assessed"},
            ]
        return card

    # A record is published at _mta-sts but its version tag does not conform,
    # so every sender discards it. Neither of the branches below fits: "no
    # record found" contradicts what the operator can see in their zone, and
    # the has-record branch narrates a policy that is not in force.
    if raw.get("malformed_record"):
        return _malformed_version_tag_card(
            "MTA-STS", raw, raw["malformed_record"],
            "Senders ignore it and deliver without the policy, so the "
            "downgrade protection MTA-STS exists to provide is not in place.",
            f"Republish the TXT record at <strong>_mta-sts.{_e(domain)}</strong> "
            f"starting with exactly <strong>v=STSv1;</strong>, keeping the "
            f"<strong>id=</strong> tag.",
        )

    raw_status = raw.get("status", "warning")
    status = _map_status(raw_status)
    txt_record = raw.get("txt_record")
    policy_mode = raw.get("policy_mode")

    if not txt_record:
        # MTA-STS protects inbound delivery. Waive it only on a positive
        # non-mail declaration (null MX or null SPF), never on absent MX alone.
        if non_mail:
            return {
                "name": "MTA-STS",
                "status": "absent",
                "pill_label": PILL_NOT_APPLICABLE,
                "verdict": "Not applicable (non-mail domain)",
                "record": None,
                "configured": False,
                "explanation": (
                    "MTA-STS protects inbound email delivery by requiring TLS encryption. "
                    "This domain declares that it does not handle email (RFC 7505 null MX "
                    "or a null SPF record), so MTA-STS is not applicable."
                ),
                "details": [
                    {"type": "info", "text": "Null MX or null SPF published: the domain declares it does not handle email"},
                    {"type": "info", "text": "MTA-STS is only relevant for domains with MX records"},
                ],
                "fix": None,
                "fix_records": None,
                "deliverability": None,
            }

        # No MX: MTA-STS names MX hosts in its policy and protects delivery
        # to them, so there is nothing for it to protect, and the roadmap
        # skips it.
        if not has_mx:
            return {
                "name": "MTA-STS",
                "status": "absent",
                "pill_label": PILL_NOT_APPLICABLE,
                "verdict": "No MX records, so there is no inbound mail to protect",
                "record": None,
                "configured": False,
                "explanation": (
                    "MTA-STS (<a href=\"https://datatracker.ietf.org/doc/html/rfc8461\" target=\"_blank\" rel=\"noopener\">RFC 8461</a>) "
                    "protects inbound delivery by requiring TLS to the MX hosts its policy names. "
                    "This domain publishes no MX records, so there are no MX hosts for a policy "
                    "to name."
                ),
                "details": [{"type": "info", "text": "No MX records, so MTA-STS is not applicable"}],
                "fix": None,
                "fix_records": None,
                "deliverability": None,
            }

        return {
            "name": "MTA-STS",
            "status": "absent",
            "pill_label": PILL_ABSENT,
            "verdict": "No MTA-STS record found",
            "record": None,
            "configured": False,
            "explanation": (
                "While DMARC protects the <em>identity</em> of the sender, "
                "MTA-STS (<a href=\"https://datatracker.ietf.org/doc/html/rfc8461\" target=\"_blank\" rel=\"noopener\">RFC 8461</a>) "
                "protects the <em>connection</em>. It prevents downgrade attacks where a network attacker "
                "forces email to be delivered without encryption. Without MTA-STS, a sending server "
                "that cannot reach your mail server over TLS falls back to plaintext and nothing tells you."
            ),
            "details": [_issue_to_detail(i) for i in raw.get("issues", [])],
            "fix": (
                f"MTA-STS requires a DNS TXT record at <strong>_mta-sts.{_e(domain)}</strong> and a "
                f"policy file hosted at <strong>https://mta-sts.{_e(domain)}/.well-known/mta-sts.txt</strong>. "
                f"The policy file specifies your MX hosts and the TLS enforcement mode."
            ),
            "fix_records": None,
            "deliverability": (
                "MTA-STS covers mail sent to you. It has no effect on how your outgoing mail is filtered."
            ),
        }

    # Has record
    if policy_mode == "enforce":
        verdict = "Enforced: senders that support MTA-STS must use encryption"
    elif policy_mode == "testing":
        verdict = "Monitoring TLS, not yet enforcing"
    elif policy_mode == "none":
        verdict = "Configured but disabled"
    else:
        verdict = f"Mode: {policy_mode}" if policy_mode else "Record found"
    # Doc 38's warn rule: in testing mode senders report TLS failures but
    # still deliver, so nothing is enforced yet.
    if policy_mode == "testing" and status == "pass":
        status = "warn"

    explanation = ""
    if policy_mode == "enforce":
        explanation = (
            "MTA-STS is in <strong>enforce</strong> mode (<a href=\"https://datatracker.ietf.org/doc/html/rfc8461\" target=\"_blank\" rel=\"noopener\">RFC 8461</a>). Sending servers that "
            "support MTA-STS are required to use authenticated TLS when delivering to your domain. "
            "If TLS cannot be established, delivery fails rather than falling back to plaintext."
        )
    elif policy_mode == "testing":
        explanation = (
            "MTA-STS is in <strong>testing</strong> mode. Senders attempt TLS but will not "
            "refuse delivery if TLS fails. TLS-RPT reports will capture any failures. "
            "Move to <strong>enforce</strong> mode once you've confirmed reliable TLS delivery."
        )
    elif policy_mode == "none":
        explanation = (
            "MTA-STS is configured but the policy mode is set to <strong>none</strong>, "
            "which disables enforcement. The record has no protective effect in this state."
        )

    # A failing card does not keep the "Enforced" verdict. Two cases (RFC
    # 8461): an enforce policy that matches none of the MX hosts is in force
    # and refuses the domain's own mail (section 5); any other error makes
    # the TXT record or the policy file invalid, so a sender that validates
    # it applies no policy (sections 3.1 to 3.3).
    _errors = [i for i in raw.get("issues", []) if i.get("severity") == "error"]
    _no_mx_covered = (policy_mode == "enforce" and bool(raw.get("policy_mx_uncovered"))
                      and raw.get("policy_mx_covered") == 0)
    if policy_mode == "enforce" and _errors and _no_mx_covered and len(_errors) == 1:
        verdict = "Enforced, but the policy names none of this domain's MX hosts"
        explanation = (
            "MTA-STS is in <strong>enforce</strong> mode (<a href=\"https://datatracker.ietf.org/doc/html/rfc8461\" target=\"_blank\" rel=\"noopener\">RFC 8461</a>), "
            "and no <strong>mx</strong> line in the policy file matches an MX host this "
            "domain publishes. A sender that honors the policy must not deliver to a host "
            "the policy does not name, so mail from those senders is not delivered."
        )
    elif _errors and policy_mode in ("enforce", "testing"):
        verdict = "Not in force: the record or the policy file is invalid"
        explanation = (
            f"The policy file says <strong>{_e(policy_mode)}</strong> mode "
            "(<a href=\"https://datatracker.ietf.org/doc/html/rfc8461\" target=\"_blank\" rel=\"noopener\">RFC 8461</a>), "
            "but the problem below makes the TXT record or the policy file invalid. A "
            "sender that validates them applies no MTA-STS policy for this domain, "
            "unless it still holds an earlier valid copy that has not expired."
        )

    details = [_issue_to_detail(i) for i in raw.get("issues", [])]
    # The first error is the fix: a warning listed ahead of it (a TXT tag
    # finding, say) is not what the card fails on.
    fix = _first_fix(_errors) or _first_fix(raw.get("issues", []))
    if not fix and policy_mode == "testing":
        fix = "Move to mode=enforce once TLS-RPT reports confirm reliable TLS delivery."

    # Enforce mode is only a pass once there is nothing left to fix. An MX
    # pattern that doesn't cover an actual MX host is a real gap the matcher
    # correctly caught, not a false positive to override.
    if policy_mode == "enforce" and raw_status != "error" and not fix:
        status = "pass"

    # mode: none withdraws the policy (RFC 8461 section 5), so senders apply
    # nothing. It graded green while the explanation said it has no
    # protective effect. Grey like an optional protocol not set up, never a
    # warning; a broken policy file still fails.
    pill_label = None
    if policy_mode == "none" and status != "fail":
        status = "absent"
        pill_label = "Turned off"

    return {
        "name": "MTA-STS",
        "status": status,
        "pill_label": pill_label,
        "verdict": verdict,
        "record": txt_record,
        "configured": bool(txt_record),
        "explanation": explanation,
        "details": details,
        "fix": fix,
        "fix_records": None,
        "ttl_info": format_ttl(raw.get("ttl")),
        "deliverability": None,
        # The published policy, so the plan can write the edited file.
        "policy_mode": policy_mode,
        # Testing mode is the only finding, so the next step is enforce. Any
        # other fix (an MX host the policy misses) has to come first, or the
        # enforce policy would refuse delivery to that host.
        "enforce_ready": policy_mode == "testing" and not [
            i for i in raw.get("issues", [])
            if i.get("fix") and not i["fix"].startswith("Move to mode=enforce")],
        "policy_mx": raw.get("policy_mx") or [],
        "policy_max_age": raw.get("policy_max_age"),
        # MX hosts no mx line matches. In enforce mode mail to them is
        # refused today, so the plan ranks the row above the optional ones.
        "mx_uncovered": raw.get("policy_mx_uncovered") or [],
    }


# ============================================================
# TLS-RPT
# ============================================================

def transform_tls_rpt(raw: Dict, domain: str, has_mx: bool = True, non_mail: bool = False) -> Dict:
    """Only a positive non-mail declaration (RFC 7505 null MX, or a null ``v=spf1 -all`` SPF record) waives this check. Absent MX alone does not: send-only subdomains have no MX and still send real mail."""
    # The lookup never completed, so "not configured" would be a claim about
    # the domain that this audit did not establish.
    if raw.get("status") == "unavailable":
        return _lookup_unavailable_card("TLS-RPT", raw, "TLS-RPT record")

    # See the same branch in transform_mta_sts. A near miss is neither an
    # absence nor a working record, and saying it is either one is a false
    # statement about the domain.
    if raw.get("malformed_record"):
        return _malformed_version_tag_card(
            "TLS-RPT", raw, raw["malformed_record"],
            "No aggregate reports are sent, and reports that never arrive "
            "look exactly like having nothing to report.",
            f"Republish the TXT record at <strong>_smtp._tls.{_e(domain)}</strong> "
            f"starting with exactly <strong>v=TLSRPTv1;</strong>, keeping the "
            f"<strong>rua=</strong> tag.",
        )

    status = _map_status(raw.get("status", "warning"))
    record = raw.get("record")

    if not record:
        # TLS-RPT reports on inbound TLS delivery issues. Waive it only on a
        # positive non-mail declaration (null MX or null SPF), never on
        # absent MX alone.
        if non_mail:
            return {
                "name": "TLS-RPT",
                "status": "absent",
                "pill_label": PILL_NOT_APPLICABLE,
                "verdict": "Not applicable (non-mail domain)",
                "record": None,
                "configured": False,
                "explanation": (
                    "TLS-RPT reports on TLS encryption failures during inbound email delivery. "
                    "This domain declares that it does not handle email (RFC 7505 null MX "
                    "or a null SPF record), so TLS-RPT is not applicable."
                ),
                "details": [
                    {"type": "info", "text": "Null MX or null SPF published: the domain declares it does not handle email"},
                    {"type": "info", "text": "TLS-RPT is only relevant for domains with MX records"},
                ],
                "fix": None,
                "fix_records": None,
            }

        if not has_mx:
            return {
                "name": "TLS-RPT",
                "status": "absent",
                "pill_label": PILL_NOT_APPLICABLE,
                "verdict": "No MX records, so there is no inbound mail to protect",
                "record": None,
                "configured": False,
                "explanation": (
                    "TLS-RPT (<a href=\"https://datatracker.ietf.org/doc/html/rfc8460\" target=\"_blank\" rel=\"noopener\">RFC 8460</a>) "
                    "reports TLS failures on inbound delivery to the domain's MX hosts. This "
                    "domain publishes no MX records, so there is no inbound delivery to report on."
                ),
                "details": [{"type": "info", "text": "No MX records, so TLS-RPT is not applicable"}],
                "fix": None,
                "fix_records": None,
            }

        return {
            "name": "TLS-RPT",
            "status": "absent",
            "pill_label": PILL_ABSENT,
            "verdict": "No TLS-RPT record found",
            "record": None,
            "configured": False,
            "explanation": (
                # Reports arrive after the failures, not before them.
                "Without <a href=\"https://datatracker.ietf.org/doc/html/rfc8460\" target=\"_blank\" "
                "rel=\"noopener\">TLS-RPT</a>, you don't hear about encryption failures when other "
                "servers deliver to you. Senders that support it send a daily report."
            ),
            "details": [_issue_to_detail(i) for i in raw.get("issues", [])],
            "fix": (
                f"Publish a TLS-RPT TXT record at <strong>_smtp._tls.{_e(domain)}</strong>. "
                f"Requires a reporting address (<strong>rua=</strong>) that can receive JSON-formatted "
                f"TLS failure reports: either your own mailbox or a reporting service."
            ),
            "fix_records": None,
        }

    destinations = raw.get("report_destinations", [])
    verdict = f"Reports to {len(destinations)} destination{'s' if len(destinations) != 1 else ''}"
    if not destinations:
        # A record that reaches nobody is not "Reports to 0 destinations".
        verdict = ("No usable report destination" if raw.get("invalid_destinations")
                   else "rua lists no destination")
    if raw.get("records_found", 0) > 1:
        verdict = (f"{raw['records_found']} TLS-RPT records published "
                   "(RFC 8460 requires exactly one)")

    explanation = (
        "TLS-RPT (<a href=\"https://datatracker.ietf.org/doc/html/rfc8460\" target=\"_blank\" rel=\"noopener\">RFC 8460</a>) is configured. Sending mail servers that support the protocol "
        "will report SMTP TLS failures to your specified destinations, giving you visibility "
        "into encryption issues on inbound delivery. This is particularly useful alongside "
        "MTA-STS or DANE to detect delivery problems caused by TLS policy enforcement."
    )
    if destinations:
        explanation += f" Reports are sent to: {_e(', '.join(destinations[:3]))}."
    else:
        explanation = (
            "A TLS-RPT record (<a href=\"https://datatracker.ietf.org/doc/html/rfc8460\" target=\"_blank\" rel=\"noopener\">RFC 8460</a>) "
            "is published, but its <strong>rua</strong> tag names no address a report can be "
            "sent to, so sending mail servers send none. Reports that never arrive look "
            "exactly like having nothing to report."
        )

    details = [_issue_to_detail(i) for i in raw.get("issues", [])]
    if destinations:
        details.insert(0, {"type": "good", "text": f"Report delivery configured ({len(destinations)} destination{'s' if len(destinations) != 1 else ''})"})

    fix = _first_fix(raw.get("issues", []))

    return {
        "name": "TLS-RPT",
        "status": status,
        "verdict": verdict,
        "record": record,
        "configured": bool(record),
        "explanation": explanation,
        "details": details,
        "fix": fix,
        "fix_records": None,
        "ttl_info": format_ttl(raw.get("ttl")),
    }


# ============================================================
# BIMI
# ============================================================

def transform_bimi(raw: Dict, domain: str, has_mx: bool = True, non_mail: bool = False) -> Dict:
    """Only a positive non-mail declaration (RFC 7505 null MX, or a null ``v=spf1 -all`` SPF record) waives this check. Absent MX alone does not: send-only subdomains have no MX and still send real mail."""
    # The lookup never completed, so "not configured" would be a claim about
    # the domain that this audit did not establish.
    if raw.get("status") == "unavailable":
        return _lookup_unavailable_card("BIMI", raw, "BIMI record")
    status = _map_status(raw.get("status", "info"))
    record = raw.get("record")
    records_found = raw.get("records_found", 0)

    if not record and records_found == 0:
        # BIMI is an email branding feature. Waive it only on a positive
        # non-mail declaration (null MX or null SPF), never on absent MX alone.
        if non_mail:
            return {
                "name": "BIMI",
                "status": "absent",
                "pill_label": PILL_NOT_APPLICABLE,
                "verdict": "Not applicable (non-mail domain)",
                "record": None,
                "records_found": 0,
                "configured": False,
                "explanation": (
                    "BIMI displays a brand logo next to emails in supporting mail clients. "
                    "This domain declares that it does not handle email (RFC 7505 null MX "
                    "or a null SPF record), so BIMI is not applicable."
                ),
                "details": [
                    {"type": "info", "text": "Null MX or null SPF published: the domain declares it does not handle email"},
                    {"type": "info", "text": "BIMI is only relevant for domains that send email"},
                ],
                "fix": None,
                "fix_records": None,
                "deliverability": None,
            }

        # BIMI is optional, so "not found" is a soft warning, not a failure.
        #
        # The verdict names the selector actually queried. This audit looks up
        # default._bimi and nothing else, and a domain may publish under any
        # selector: the BIMI specification lets a message name one in a
        # BIMI-Selector header field, and receivers then query
        # <selector>._bimi.<domain> instead. "No BIMI record found" therefore
        # asserted more than the query established, and the fix text told an
        # operator using a custom selector to publish a record they already
        # have. This is GitHub issue 26.
        #
        # Verified against draft-brand-indicators-for-message-identification-14
        # (the current Internet-Draft, May 2026; BIMI is not an RFC): the
        # default selector is "default", and a Domain Owner "may override the
        # use of the default selector and specify the use of an alternative
        # using the [RFC5322]-compliant header 'BIMI-Selector'".
        return {
            "name": "BIMI",
            # BIMI is optional brand display, not a security control, and a
            # domain that has not adopted it has done nothing wrong. It used to
            # be a pass with a "Not configured" pill, which claimed something
            # was correct when nothing was published. Doc 38: absent.
            "status": "absent",
            "pill_label": PILL_ABSENT,
            "verdict": "No BIMI record at the default selector",
            "record": None,
            "records_found": 0,
            "configured": False,
            "explanation": (
                "BIMI (Brand Indicators for Message Identification) is not a security protocol. "
                "It is a brand recognition feature that displays your logo next to emails in "
                "supporting clients (Gmail, Apple Mail, Yahoo Mail). "
                "BIMI is currently a draft standard, not a published RFC. "
                "It requires DMARC at p=quarantine or p=reject as a prerequisite. "
                f"This audit queried <strong>default._bimi.{_e(domain)}</strong> and found no "
                "record there. That is the name receivers use unless a message names another "
                "one, so if this domain publishes under a custom selector, mail carrying a "
                "BIMI-Selector header may still display a logo."
            ),
            "details": [
                {"type": "info", "text": f"Queried default._bimi.{_e(domain)}, the selector receivers use by default"},
                {"type": "info", "text": "A custom selector cannot be discovered from DNS. It is named by the BIMI-Selector header on a sent message, and receivers query <selector>._bimi instead"},
                {"type": "info", "text": "Requires DMARC policy of p=quarantine or p=reject"},
            ],
            "fix": (
                f"If this domain already publishes BIMI under a custom selector, no change is "
                f"needed: check the s= value of the BIMI-Selector header on a message it sent. "
                f"To publish at the default selector, BIMI requires DMARC at p=quarantine or "
                f"p=reject, an SVG logo in Tiny P/S format hosted at a public URL, and a BIMI "
                f"TXT record at <strong>default._bimi.{_e(domain)}</strong>. "
                "Gmail requires a certificate in the a= tag: a VMC, which needs a registered trademark, or a CMC, which needs proof the logo has been in use for at least a year. Yahoo Mail can display the logo without one. Apple Mail requires a VMC."
            ),
            "fix_records": None,
            "deliverability": (
                "BIMI displays your brand logo next to emails in Gmail, Apple Mail, and Yahoo Mail. "
                "It does not affect whether email reaches the inbox. "
                "BIMI requires DMARC at p=quarantine or p=reject first."
            ),
        }

    logo_url = raw.get("logo_url")
    vmc_url = raw.get("vmc_url")

    # A record with no logo and no certificate is a declination: the BIMI
    # draft's "v=BIMI1; l=; a=;" says this domain publishes no brand
    # indicator. proton.me publishes one (through a CNAME to protonmail.ch)
    # and the card graded it a green "Record found", which protocol coverage
    # then counted as BIMI configured. Grey like an optional protocol not set
    # up. A record with real errors (two records, a bad version) still goes
    # down the normal path and fails.
    if (record and not logo_url and not vmc_url and status != "fail"
            and records_found <= 1):
        return {
            "name": "BIMI",
            "status": "absent",
            "pill_label": "Declined",
            "verdict": "Declines BIMI at the default selector",
            "record": record,
            "records_found": records_found,
            "configured": False,
            "declined": True,
            "explanation": (
                f"The record at <strong>default._bimi.{_e(raw.get('inherited_from') or domain)}</strong> publishes no logo "
                "and no certificate. That is a BIMI declination: the domain states that it "
                "does not want a brand logo shown. BIMI is a brand recognition feature, not "
                "a security protocol, so nothing here needs fixing."
            ),
            "details": [
                {"type": "info", "text": "No logo (l=) and no certificate (a=): a declination record"},
                {"type": "info", "text": "Receivers show no brand logo for this domain"},
            ],
            "fix": None,
            "fix_records": None,
            "ttl_info": format_ttl(raw.get("ttl")),
            "deliverability": None,
        }

    if vmc_url:
        verdict = "Certificate referenced (VMC or CMC)"
    elif logo_url:
        verdict = "Logo configured"
    else:
        verdict = "Record found"

    explanation = "BIMI record is published. BIMI is a brand recognition feature, not a security protocol."
    if logo_url:
        explanation += " Your brand logo URL is configured."
    if vmc_url:
        explanation += " A certificate (VMC or CMC) is referenced in the <strong>a=</strong> tag."
    elif not vmc_url:
        explanation += (
            " <strong>Note:</strong> No certificate is referenced in the <strong>a=</strong> tag. "
            "Gmail requires a certificate in the a= tag: a VMC, which needs a registered trademark, or a CMC, which needs proof the logo has been in use for at least a year. Yahoo Mail can display the logo without one. Apple Mail requires a VMC."
        )

    details = [_issue_to_detail(i) for i in raw.get("issues", [])]

    # Add SVG validation summary to details
    svg_validated = raw.get("svg_validated")
    svg_profile = raw.get("svg_profile")
    if svg_validated is True:
        if svg_profile == "tiny-ps":
            details.append({"type": "good", "text": f"SVG validated (profile: {svg_profile})"})
        elif svg_profile == "tiny":
            details.append({"type": "warning", "text": "SVG profile is 'tiny' but BIMI requires 'tiny-ps'. Gmail and other clients will reject this."})
        elif svg_profile:
            details.append({"type": "warning", "text": f"SVG parsed but profile is '{svg_profile}' (expected tiny-ps)"})
        else:
            details.append({"type": "warning", "text": "SVG parsed but baseProfile not declared (expected tiny-ps)"})
    elif svg_validated is False:
        details.append({"type": "error", "text": "SVG validation failed"})
        status = "fail"

    fix = _first_fix(raw.get("issues", []))

    return {
        "name": "BIMI",
        "status": status,
        "verdict": verdict,
        "record": record,
        "records_found": records_found,
        "configured": bool(record),
        "explanation": explanation,
        "details": details,
        "fix": fix,
        "fix_records": None,
        "ttl_info": format_ttl(raw.get("ttl")),
        "deliverability": None,
    }


# ============================================================
# DNSSEC
# ============================================================

def transform_dnssec(raw: Dict, domain: str = "") -> Dict:
    zone = raw.get("zone_graded")
    # The audited name is not a zone apex, so the enclosing zone was graded
    # and every fix below applies to that zone.
    card = _transform_dnssec_card(raw, zone or domain)
    if zone:
        _note = (f"{_e(domain or raw.get('queried_name') or '')} is not a zone apex, so it "
                 f"has no DNSKEY of its own: its DNSSEC is that of the zone "
                 f"<strong>{_e(zone)}</strong>, which is what this card grades.")
        card["explanation"] = _note + " " + (card.get("explanation") or "")
        card["details"] = [{"type": "info", "text": (
            f"Graded the zone {_e(zone)}: {_e(domain or raw.get('queried_name') or '')} "
            "is not a zone apex")}] + list(card.get("details") or [])
    # Doc 86: a card that is not a pass points at the article. No link on a
    # clean card.
    if card.get("status") != "pass" and card.get("explanation"):
        card["explanation"] = card["explanation"].rstrip() + " " + ARTICLE_DNSSEC
    return card


def _transform_dnssec_card(raw: Dict, domain: str = "") -> Dict:
    # The DNSKEY query never completed (SERVFAIL, NoNameservers, or a
    # timeout on both attempts), so has_dnssec=False here is not a real
    # negative answer. Reporting it as "not configured" told a signed and
    # anchored domain it had no DNSSEC, off the back of one failed query.
    # A confirmed bogus zone is a finding, whatever the DNSKEY query did.
    if raw.get("lookup_failed") and raw.get("dnssec_state") != "bogus":
        return _lookup_unavailable_card("DNSSEC", raw, "DNSSEC records", pill_label="Not confirmed")

    has_dnssec = raw.get("has_dnssec", False)
    dnssec_state = raw.get("dnssec_state", "insecure")
    algorithms = raw.get("algorithms", [])
    key_count = raw.get("key_count", 0)
    has_ds = raw.get("has_ds", False)
    validated_by_resolver = raw.get("validated_by_resolver", False)
    issues = raw.get("issues", [])
    status = _map_status(raw.get("status", "ok"))

    # Bogus state: DNSSEC is configured but signatures fail validation.
    # This is an availability issue, not just a security one — render it
    # with a fail status and a clear, actionable fix.
    if dnssec_state == "bogus":
        details = []
        for issue in issues:
            details.append(_issue_to_detail(issue))
        bogus_fix = (
            f"Run 'delv {_e(domain)}' locally for a chain analysis, or open "
            f"<a href=\"https://dnsviz.net/d/{_e(domain)}/dnssec/\" target=\"_blank\" rel=\"noopener\">"
            f"https://dnsviz.net/d/{_e(domain)}/dnssec/</a> in a browser. "
            f"If a key rollover is in progress, coordinate with your registrar "
            f"to update the DS record at the parent zone."
        )
        return {
            "name": "DNSSEC",
            "status": "fail",
            "pill_label": "Bogus",
            "verdict": "DNSSEC validation failure (zone is bogus)",
            "record": None,
            "configured": True,
            "explanation": (
                "DNSSEC is configured but its signatures fail to validate. "
                "Validating resolvers (Cloudflare 1.1.1.1, Quad9 9.9.9.9, "
                "Google 8.8.8.8) return SERVFAIL for this "
                "domain, so users behind those resolvers cannot reach it. "
                "Common causes: expired RRSIGs, an orphaned DS record at the "
                "parent after a key rollover, or a KSK/ZSK mismatch."
            ),
            "details": details,
            "fix": bogus_fix,
            "fix_records": None,
            "ttl_info": format_ttl(raw.get("ttl")),
        }

    if not has_dnssec:
        details = [
            {"type": "warning", "text": "No DNSKEY records found"},
            {"type": "info", "text": "DNSSEC requires support from both your registrar and DNS hosting provider"},
        ]
        for issue in issues:
            details.append(_issue_to_detail(issue))

        return {
            "name": "DNSSEC",
            "status": "absent",
            "pill_label": PILL_ABSENT,
            "verdict": "DNSSEC not configured",
            "record": None,
            "configured": False,
            "explanation": (
                "DNSSEC (<a href=\"https://datatracker.ietf.org/doc/html/rfc4033\" target=\"_blank\" rel=\"noopener\">RFC 4033</a>/4034/4035) cryptographically signs DNS records so that "
                "resolvers can verify responses have not been tampered with, preventing cache "
                "poisoning and DNS spoofing. It is also a prerequisite for DANE. "
                "Enabling DNSSEC requires coordination between your registrar (for the DS record) "
                "and your DNS hosting provider (for DNSKEY records and zone signing)."
            ),
            "details": details,
            "fix": (
                "Enable DNSSEC through your DNS hosting provider, then publish the DS record "
                "at your domain registrar to complete the chain of trust. "
                "Many registrars and DNS hosts support this through their control panels."
            ),
            "fix_records": None,  # DNSSEC requires registrar/DNS provider activation, not manual DNS records
            "ttl_info": format_ttl(raw.get("ttl")),
        }

    # Has DNSSEC
    details = []
    details.append({"type": "good", "text": f"DNSKEY records found ({key_count} key{'s' if key_count != 1 else ''})"})

    chain_valid = raw.get("chain_valid")

    if has_ds:
        details.append({"type": "good", "text": "DS record present at parent (chain of trust anchored)"})
        # Chain verification result
        if chain_valid is True:
            details.append({"type": "good", "text": "DS digest matches DNSKEY (chain of trust verified)"})
        elif chain_valid is False:
            details.append({"type": "error", "text": "DS digest does not match any DNSKEY (chain of trust not valid; validating resolvers will return SERVFAIL)"})
    elif not validated_by_resolver:
        # No direct DS evidence and no AD-bit corroboration: real warning.
        # When AD is set the audit engine emits an info-level annotation
        # which is rendered below by the issues loop.
        details.append({"type": "warning", "text": "No DS record at parent zone (chain may not validate)"})

    # Show algorithms
    # No algorithm validators accept: every one is deprecated or rarely
    # implemented, so they treat the zone as unsigned.
    no_usable_algo = bool(algorithms) and all(
        a.get("deprecated") or a.get("unsupported") for a in algorithms)
    for algo in algorithms:
        if algo.get("deprecated"):
            details.append({"type": "error", "text": f"Algorithm {algo['number']}: {algo['name']}"})
        elif algo.get("legacy"):
            details.append({"type": "warning", "text": f"Algorithm {algo['number']}: {algo['name']}"})
        elif algo.get("unsupported"):
            details.append({
                "type": "warning" if no_usable_algo else "info",
                "text": f"Algorithm {algo['number']}: {algo['name']}. Few resolvers implement it"
                        + (", and those that do not treat the zone as unsigned"
                           if no_usable_algo else ""),
            })
        else:
            details.append({"type": "good", "text": f"Algorithm {algo['number']}: {algo['name']}"})

    # Append issues from audit engine (skip algorithm issues already shown above)
    for issue in issues:
        text = (issue.get("issue") or "").lower()
        if "algorithm" not in text:
            details.append(_issue_to_detail(issue))

    # Verdict
    if no_usable_algo:
        verdict = ("Signed, but only with an algorithm resolvers do not accept (algorithm "
                   + ", ".join(str(a["number"]) for a in algorithms) + ")")
    elif algorithms:
        algo_names = [a["name"].split(" (")[0] for a in algorithms]
        verdict = f"DNS records cryptographically signed ({', '.join(algo_names)})"
    else:
        verdict = "DNS records cryptographically signed"

    # signed_unanchored: DNSKEY published but no DS at parent. Effectively
    # insecure for end users behind validating resolvers, so render with
    # warn status and a distinct pill — never green. Not when a validating
    # resolver set the AD flag: the chain validated, so a DS record exists
    # and this audit only failed to fetch it.
    unanchored = dnssec_state == "signed_unanchored" and not validated_by_resolver
    if unanchored:
        verdict = "DNSKEY published but unanchored (no DS at parent)"

    # Downgrade status if issues exist. AD-bit corroboration keeps the
    # DNSSEC card at "pass" even when DS isn't directly observable.
    if any(a.get("deprecated") for a in algorithms):
        status = "fail"
    elif chain_valid is False:
        status = "fail"
    elif unanchored:
        status = "warn"
    elif not has_ds and not validated_by_resolver:
        status = "warn"

    fix = _first_fix(issues)
    if not fix and not has_ds and not validated_by_resolver:
        fix = "Add a DS record at your domain registrar to complete the DNSSEC chain of trust."
    # A pass card carries no fix: the AD flag note's "no action needed" is
    # already an info line above.
    if status == "pass":
        fix = None

    if status == "pass":
        explanation = (
            "DNSSEC is on. Resolvers that check signatures can confirm your DNS answers "
            "were not altered."
        )
    elif no_usable_algo or raw.get("ds_digest_unsupported"):
        explanation = (
            "The zone is signed, but only with an algorithm or DS digest that resolvers do "
            "not support or no longer accept. They treat it as unsigned, so it gets none of "
            "DNSSEC's protection."
        )
    elif chain_valid is not False and (has_ds or validated_by_resolver):
        # The chain validates. What is weak is an algorithm or a digest.
        explanation = (
            "DNSSEC is on, but it uses an algorithm or digest that is being retired. "
            "Resolvers that have already dropped it treat the zone as unsigned."
        )
    else:
        explanation = (
            "The zone is signed, but resolvers cannot verify it yet, so it gets none of "
            "DNSSEC's protection."
        )

    result = {
        "name": "DNSSEC",
        "status": status,
        "verdict": verdict,
        "record": None,
        "configured": True,
        # A DS mismatch or an unanchored signed zone lands here as fail or
        # warn, and gets none of the protection the pass sentence promises.
        "explanation": explanation,
        "details": details,
        "fix": fix,
        "fix_records": None,
        "ttl_info": format_ttl(raw.get("ttl")),
    }
    if unanchored:
        result["pill_label"] = "Signed but unanchored"
    return result


# ============================================================
# CAA
# ============================================================

def transform_caa(raw: Dict, domain: str) -> Dict:
    # At least one level of the CAA tree walk (RFC 8659 section 3) never
    # completed, so the walk cannot say the tree published nothing: the
    # level that failed might have carried a CAA record. Reporting "any CA
    # can issue" from an incomplete walk is a claim about the whole parent
    # chain that no query supported.
    if raw.get("lookup_failed"):
        return _lookup_unavailable_card("CAA", raw, "CAA records")

    record_count = raw.get("record_count", 0)
    records = raw.get("records", [])
    authorized_cas = raw.get("authorized_cas", [])
    wildcard_cas = raw.get("wildcard_cas", [])
    has_issue = raw.get("has_issue", False)
    has_issuewild = raw.get("has_issuewild", False)
    has_iodef = raw.get("has_iodef", False)
    iodef_destinations = raw.get("iodef_destinations", [])
    issues = raw.get("issues", [])
    status = _map_status(raw.get("status", "warning"))

    if record_count == 0:
        details = []
        for issue in issues:
            details.append(_issue_to_detail(issue))
        if not details:
            details.append({"type": "warning", "text": "Any Certificate Authority can issue certificates for this domain"})

        return {
            "name": "CAA",
            "status": "absent",
            "pill_label": PILL_ABSENT,
            "verdict": "No CAA records found",
            "record": None,
            "configured": False,
            "explanation": (
                "CAA records (<a href=\"https://datatracker.ietf.org/doc/html/rfc8659\" target=\"_blank\" rel=\"noopener\">RFC 8659</a>) specify which Certificate Authorities are authorized "
                "to issue TLS certificates for your domain. Compliant CAs must check CAA records "
                "before issuance."
            ),
            "details": details,
            "fix": (
                "Publish CAA records specifying which Certificate Authorities may issue certificates "
                "for your domain. Requires knowing which CAs you use. Use <code>issue</code> to "
                "authorize your CA, <code>issuewild</code> for wildcard policy, and <code>iodef</code> "
                "to receive violation alerts."
            ),
            "fix_records": None,
        }

    # Has CAA records
    record_display = "\n".join(r["raw"] for r in records)

    # Build details
    details = []

    if authorized_cas:
        for ca in authorized_cas:
            details.append({"type": "good", "text": f"Authorized CA: {ca}"})
    elif has_issue and not any(i.get("tag") == "issue" for i in raw.get("invalid_issuers") or []):
        details.append({"type": "info", "text": "Certificate issuance restricted (issue \";\")"})

    if wildcard_cas:
        for ca in wildcard_cas:
            details.append({"type": "good", "text": f"Wildcard CA: {ca}"})
    elif has_issuewild and not any(i.get("tag") == "issuewild" for i in raw.get("invalid_issuers") or []):
        details.append({"type": "info", "text": "Wildcard issuance blocked (issuewild \";\")"})

    if has_iodef:
        for dest in iodef_destinations:
            details.append({"type": "good", "text": f"Violation reports: {dest}"})
    
    if has_issue and has_issuewild and has_iodef:
        details.append({"type": "good", "text": "Complete CAA configuration (issue + issuewild + iodef)"})

    # Append issues
    for issue in issues:
        details.append(_issue_to_detail(issue))

    # Verdict
    if authorized_cas:
        if len(authorized_cas) == 1:
            verdict = f"Restricted to {authorized_cas[0]}"
        else:
            verdict = f"{len(authorized_cas)} CAs authorized"
    elif not has_issue and has_issuewild:
        verdict = "Only wildcard certificates restricted"
    elif not has_issue:
        verdict = "No issuer named: any CA may issue"
    else:
        verdict = "Certificate issuance restricted"

    # A record that does not do what it was published for leads the verdict.
    invalid_issuers = raw.get("invalid_issuers") or []
    critical_unknown = any(
        str(i.get("issue", "")).startswith("Unknown critical CAA tag") for i in issues
    )
    if invalid_issuers:
        verdict = f"Issuer is not a domain name: {invalid_issuers[0]['value']}"
    elif critical_unknown:
        verdict = "A critical tag blocks issuance"

    # Status logic. A warning the check raised (an unknown critical tag, an
    # iodef value that is not a URL) outranks the presence of an issue tag.
    if any(i.get("severity") == "error" for i in issues):
        status = "fail"
    elif any(i.get("severity") == "warning" for i in issues):
        status = "warn"
    elif record_count > 0 and has_issue:
        status = "pass"

    # A pass card carries no fix; a suggestion like adding iodef or
    # issuewild is an optional improvement, already listed as an info
    # detail above, not something a passing card should also be fixing.
    fix = None if status == "pass" else _first_fix(issues)

    return {
        "name": "CAA",
        "status": status,
        "verdict": verdict,
        "record": record_display,
        "configured": True,
        "explanation": (
            "CAA records (<a href=\"https://datatracker.ietf.org/doc/html/rfc8659\" target=\"_blank\" rel=\"noopener\">RFC 8659</a>) restrict which Certificate Authorities may issue TLS certificates "
            "for your domain. Compliant CAs check these records before issuance and must not issue "
            "if they are not listed. Certificate Transparency logs can be used to detect issuance "
            "by CAs not authorized in your CAA records."
        ),
        "details": details,
        "fix": fix,
        "fix_records": None,
        "ttl_info": format_ttl(raw.get("ttl")),
    }


# ============================================================
# DANE
# ============================================================

def transform_dane(raw: Dict, domain: str) -> Dict:
    card = _transform_dane_card(raw, domain)
    # Doc 86: a card that is not a pass points at the article, except with no
    # MX hosts, where there is no inbound mail to protect.
    no_mx = not raw.get("mx_unavailable") and not raw.get("mx_hosts_checked", 0)
    if card.get("status") != "pass" and not no_mx and card.get("explanation"):
        card["explanation"] = card["explanation"].rstrip() + " " + ARTICLE_DANE
    return card


def _transform_dane_card(raw: Dict, domain: str) -> Dict:
    has_tlsa = raw.get("has_tlsa", False)
    # Three-state. None means the DNSSEC check did not complete, so this card
    # may not say DNSSEC is missing, and may not say the DANE chain is valid.
    dnssec_ok = raw.get("dnssec_validated", False)
    mx_checked = raw.get("mx_hosts_checked", 0)
    mx_with_tlsa = raw.get("mx_hosts_with_tlsa", 0)
    tlsa_records = raw.get("tlsa_records", [])
    issues = raw.get("issues", [])
    # MX hosts whose TLSA query did not complete: not covered, not missing,
    # and not in the coverage ratio.
    unchecked_hosts = raw.get("mx_hosts_unchecked") or [
        hr["mx_host"] for hr in tlsa_records if not hr.get("found") and hr.get("error")]

    # The MX lookup never completed, so "no MX hosts" was never established.
    # This branch used to answer pass / "N/A" / "No MX hosts to check": a green
    # card asserting something about the domain that no query supported.
    if raw.get("mx_unavailable"):
        return _lookup_unavailable_card("DANE", raw, "MX records, which DANE is keyed on")

    # No MX hosts to check
    if mx_checked == 0:
        return {
            "name": "DANE",
            "status": "absent",
            "pill_label": PILL_NOT_APPLICABLE,
            "verdict": "No MX records, so there is no inbound mail to protect",
            "record": None,
            "configured": False,
            "explanation": (
                "DANE (<a href=\"https://datatracker.ietf.org/doc/html/rfc7672\" target=\"_blank\" rel=\"noopener\">RFC 7672</a>) publishes TLSA records that allow sending servers to verify "
                "your mail server's TLS certificate directly via DNS, without relying on a CA. "
                "This domain has no MX records, so DANE is not applicable."
            ),
            "details": [{"type": "info", "text": "No MX records, so DANE is not applicable"}],
            "fix": None,
            "fix_records": None,
        }

    # Has TLSA. RFC 7672 section 2.2.1: the TLSA RRset that has to validate is
    # the one at _25._tcp.<mx-host>, in the MX host's own zone, so validation
    # is read per host from the AD flag on that answer. The audited domain's
    # DNSSEC only decides whether its MX RRset can be forged, a separate
    # statement below. Keying the verdict on the domain told an unsigned
    # domain on a signed provider that senders ignore valid TLSA, and a
    # signed domain on an unsigned MX host that its chain was valid.
    if has_tlsa:
        found = [hr for hr in tlsa_records if hr.get("found")]
        # Protected: the answer validates and at least one record in it is
        # one a sender can use (RFC 7672 section 2.2). A result stored
        # before the usable field reads as usable.
        validated = [hr["mx_host"] for hr in found
                     if hr.get("validated") and hr.get("usable", True)]
        unvalidated = [hr["mx_host"] for hr in found if not hr.get("validated")]
        unusable = [hr["mx_host"] for hr in found
                    if hr.get("validated") and not hr.get("usable", True)]
        missing = [hr["mx_host"] for hr in tlsa_records
                   if not hr.get("found") and not hr.get("error")]
        details = []
        for hr in tlsa_records:
            if hr.get("found"):
                ok = bool(hr.get("validated"))
                for rec in hr.get("records", []):
                    details.append({
                        "type": ("error" if rec.get("malformed")
                                 else "warning" if rec.get("usable") is False
                                 else "good" if ok else "info"),
                        "text": f"{hr['mx_host']}: {rec['usage_name']}, {rec['selector_name']}, {rec['matching_type_name']}"
                    })
                details.append(
                    {"type": "good", "text": f"{hr['mx_host']}: TLSA validates under DNSSEC"}
                    if ok else
                    {"type": "error", "text": f"{hr['mx_host']}: TLSA present but not DNSSEC validated, so senders that implement RFC 7672 ignore it"}
                )
            elif hr.get("error"):
                details.append({"type": "info", "text": (
                    f"{hr['mx_host']}: the TLSA lookup did not complete, so this host was "
                    "not checked")})

        _answered = mx_checked - len(unchecked_hosts)
        if mx_with_tlsa == _answered and not unchecked_hosts:
            details.append({"type": "good", "text": f"All {mx_checked} MX host{'s' if mx_checked != 1 else ''} have TLSA records"})
        elif not missing and mx_with_tlsa == _answered:
            details.append({"type": "good", "text": (
                f"All {_answered} MX host{'s' if _answered != 1 else ''} checked "
                f"{'have' if _answered != 1 else 'has'} TLSA records")})
        elif missing:
            details.append({"type": "warning", "text": f"Missing DANE on: {', '.join(missing)}"})

        # The domain's own zone decides whether its MX records can be forged.
        if dnssec_ok is False:
            _unanchored = raw.get("dnssec_state") == "signed_unanchored"
            details.append({"type": "info", "text": (
                ("This domain's zone is signed but has no DS record at the parent"
                 if _unanchored else "This domain's zone is not DNSSEC-signed")
                + ", so its MX records are not authenticated and an attacker on the path "
                "could redirect mail to other hosts."
                + (" The TLSA records above still protect mail that reaches these MX hosts."
                   if validated else "")
            )})
        elif dnssec_ok:
            details.append({"type": "good", "text": "This domain's MX records are DNSSEC-signed, so they cannot be forged to redirect mail"})

        for issue in issues:
            if not (issue.get("issue") or "").startswith("TLSA not DNSSEC validated on "):
                details.append(_issue_to_detail(issue))

        _n = len(validated)
        _malformed_hosts = [hr["mx_host"] for hr in found
                            if any(r.get("malformed") for r in hr.get("records", []))]
        if unvalidated and not validated and not unusable:
            status = "warn"
            verdict = "TLSA present but not DNSSEC validated"
        elif not validated:
            status = "warn"
            # Malformed records can never be used. The PKIX usages are ones
            # a sender may ignore (RFC 7672 section 3.1.3), not must.
            verdict = ("TLSA records published, but none that senders can use"
                       if _malformed_hosts else
                       "TLSA records published, but senders may ignore them")
        elif unvalidated or unusable:
            status = "warn"
            verdict = f"DANE-protected on {_n}/{_answered} MX hosts" + (
                f", TLSA not validated on {len(unvalidated)}" if unvalidated else "") + (
                f", TLSA not usable on {len(unusable)}" if unusable else "")
        else:
            status = "pass"
            if any(i.get("severity") == "warning" for i in issues) or mx_with_tlsa < _answered:
                status = "warn"
            verdict = f"DANE-protected ({_n}/{_answered} MX hosts)"
        if unchecked_hosts:
            verdict += f", {len(unchecked_hosts)} not checked"
        # A record that can never match is a broken record.
        _errors = [i for i in issues if i.get("severity") == "error"]
        if _errors:
            status = "fail"
            if validated and not (unvalidated or unusable):
                verdict += ", with a TLSA record that cannot be used"

        if unvalidated:
            explanation = (
                f"TLSA records are published for {', '.join(unvalidated)}, but those answers did "
                "not validate under DNSSEC. DANE (<a href=\"https://datatracker.ietf.org/doc/html/rfc7672\" target=\"_blank\" rel=\"noopener\">RFC 7672</a>) "
                "section 2.2.1 has senders use a TLSA RRset only when it validates in the MX "
                "host's zone, so senders ignore these records and fall back to opportunistic "
                "TLS for those hosts."
            )
            fix: Optional[str] = (
                f"Sign the DNS zone that holds {', '.join(unvalidated)} with DNSSEC and publish "
                "its DS record, or ask the operator of that host to. The TLSA records already "
                "published take effect once they validate."
            )
        elif unusable:
            explanation = (
                f"TLSA records are published for {', '.join(unusable)}, but none of them is "
                + ("one a sending server can use. "
                   if any(h in _malformed_hosts for h in unusable) else
                   "one a sending server has to use: section 3.1.3 lets senders treat the "
                   "PKIX usages (0 and 1) as unusable. ")
                + "DANE (<a href=\"https://datatracker.ietf.org/doc/html/rfc7672\" target=\"_blank\" rel=\"noopener\">RFC 7672</a>) "
                "section 2.2 has a sender that finds no usable TLSA record still require TLS "
                "but not check the certificate, so DANE does not authenticate "
                f"{'that host' if len(unusable) == 1 else 'those hosts'}."
            )
            fix = _first_fix(_errors) or _first_fix(issues)
        else:
            explanation = (
                "DANE (<a href=\"https://datatracker.ietf.org/doc/html/rfc7672\" target=\"_blank\" rel=\"noopener\">RFC 7672</a>) is configured: "
                "the TLSA records at each MX host validate under DNSSEC in that host's zone. Sending "
                "mail servers that implement RFC 7672 can verify your mail server's TLS certificate "
                "through those records, independent of the public CA trust model."
            )
            fix = _first_fix(_errors) or _first_fix(issues)
            if not fix and missing:
                fix = f"Add TLSA records for: {', '.join(missing)}"

        return {
            "name": "DANE",
            "status": status,
            "verdict": verdict,
            "record": None,
            "configured": True,
            "explanation": explanation,
            "details": details,
            "fix": fix,
            "fix_records": None,
            "ttl_info": format_ttl(raw.get("ttl")),
        }

    # No TLSA, and the MX host belongs to someone else.
    #
    # RFC 7672 section 3 puts TLSA records at the MX host, so who operates that
    # host decides whether the domain owner can act on this card at all. Telling
    # an operator to "generate a TLSA record" for a name they do not control is
    # advice they cannot follow, and a warning they cannot clear is information
    # wearing a warning's colour.
    _providers = raw.get("mx_providers") or []
    _hosts = [h.lower() for h in (raw.get("mx_hostnames") or [])]

    _host_providers = raw.get("mx_host_providers")

    def _every_host(prefix):
        # Every MX host, not any. A domain listing its own host beside the
        # provider's controls that host, so "not under this domain's control"
        # is false for it and the generic advice below applies instead.
        if _host_providers is None:  # a result stored before this field
            return any(p.startswith(prefix) for p in _providers)
        return bool(_host_providers) and all(p.startswith(prefix) for p in _host_providers)

    if _every_host("Google Workspace"):
        # Verified 2026-09-08: no TLSA at smtp.google.com, aspmx.l.google.com or
        # alt1.aspmx.l.google.com, and google.com publishes no DS record. Google
        # neither publishes TLSA for its MX hosts nor signs the zone they live
        # in, so a Workspace-hosted domain cannot do DANE by any action of its
        # own. MTA-STS is the transport protection that applies instead.
        return {
            "name": "DANE",
            "status": "absent",
            "pill_label": PILL_NOT_APPLICABLE,
            "verdict": "DANE is not available on Google Workspace",
            "record": None,
            "configured": False,
            "explanation": (
                "DANE (<a href=\"https://datatracker.ietf.org/doc/html/rfc7672\" "
                "target=\"_blank\" rel=\"noopener\">RFC 7672</a>) requires a TLSA record "
                "published at the mail server's own hostname, inside a DNSSEC-signed zone. "
                "This domain's mail is handled by Google Workspace, so those hostnames "
                "belong to Google, and Google publishes no TLSA records for them. There is "
                "nothing the domain owner can publish to change that. "
                "MTA-STS is the transport protection that applies to this configuration."
            ),
            "details": [
                {"type": "info", "text": "Mail is handled by Google Workspace, so the MX hostnames are not under this domain's control"},
                {"type": "info", "text": "Google publishes no TLSA records for its Workspace MX hosts"},
                {"type": "info", "text": "MTA-STS is the transport protection available here. See the MTA-STS card above."},
            ],
            "fix": None,
            "fix_records": None,
            "ttl_info": format_ttl(raw.get("ttl")),
        }

    _LEGACY_MS_MX = (
        ".mail.protection.outlook.com",
        ".mail.eo.outlook.com",
        ".mail.protection.outlook.de",
    )
    if (_every_host("Microsoft 365")
            and any(h.endswith(_LEGACY_MS_MX) for h in _hosts)):
        # Microsoft supports inbound SMTP DANE, but not by the owner publishing
        # TLSA: Exchange Online issues a new MX host under mx.microsoft and
        # publishes the TLSA for it. Every step below is from Microsoft's "How
        # SMTP DNS-based Authentication of Named Entities (DANE) works", section
        # "Inbound SMTP DANE with DNSSEC", read 2026-09-08. Nothing here is
        # inferred: the two-stage priority change in particular is theirs.
        return {
            "name": "DANE",
            "status": "absent",
            "pill_label": "Available, not enabled",
            # The pill already says "Available, not enabled"; the verdict says
            # what is available. The longer sentence repeated the pill and was
            # cut off on the results card.
            "verdict": "Exchange Online can publish it for you",
            "record": None,
            "configured": False,
            "explanation": (
                "DANE (<a href=\"https://datatracker.ietf.org/doc/html/rfc7672\" "
                "target=\"_blank\" rel=\"noopener\">RFC 7672</a>) requires a TLSA record at "
                "the mail server's hostname. This domain's mail is handled by Microsoft 365 "
                "on a legacy MX host, so that record is Microsoft's to publish, not yours. "
                "Exchange Online supports inbound SMTP DANE: you enable DNSSEC for the "
                "domain, move the MX to the <strong>mx.microsoft</strong> host that "
                "Exchange Online issues, and Microsoft publishes the TLSA records for it."
            ),
            "details": [
                {"type": "info", "text": "Mail is handled by Microsoft 365 on a legacy mail.protection.outlook.com MX host"},
                {"type": "info", "text": "Enable-DnssecForVerifiedDomain returns a new MX target ending in mx.microsoft; Microsoft publishes the TLSA records for that host"},
                {"type": "warning", "text": "If this domain uses MTA-STS, set the policy mode to testing and update the policy id, then wait out max_age before changing the MX"},
            ],
            "fix": (
                "In Exchange Online PowerShell, run <strong>Enable-DnssecForVerifiedDomain "
                "-DomainName &lt;domain&gt;</strong>. It returns a DnssecMxValue ending in "
                "<strong>mx.microsoft</strong>. Add that as a new MX record at priority 20, "
                "verify it with the Remote Connectivity Analyzer inbound SMTP test, then set "
                "the new record to priority 0 and the legacy record to 30 before deleting the "
                "legacy MX. Finally run <strong>Enable-SmtpDaneInbound -DomainName "
                "&lt;domain&gt;</strong>. Full procedure: "
                "<a href=\"https://learn.microsoft.com/exchange/security-and-compliance/how-dane-secures-email\" "
                "target=\"_blank\" rel=\"noopener\">How SMTP DANE works</a>."
            ),
            "fix_records": None,
            "ttl_info": format_ttl(raw.get("ttl")),
        }

    # No TLSA found, but every TLSA query failed: nothing was learned, so
    # this is not "no TLSA records" (docs/decisions/2026-09-02).
    if tlsa_records and all(hr.get("error") for hr in tlsa_records):
        return _lookup_unavailable_card("DANE", raw, "TLSA records")

    # Every MX host is a hosted provider's (Proofpoint, Mimecast, ...), the
    # same reasoning as Google above: the TLSA would sit in the provider's
    # zone, so there is nothing for the domain owner to publish. Microsoft 365
    # on its new mx.microsoft hosts is left to the generic advice, since the
    # owner turns DANE on there with Enable-SmtpDaneInbound.
    if (_host_providers and all(_host_providers)
            and not any(p.startswith("Microsoft 365") for p in _host_providers)):
        _names = _join_names(sorted(set(_host_providers)))
        return {
            "name": "DANE",
            "status": "absent",
            "pill_label": PILL_NOT_APPLICABLE,
            "verdict": f"Not published by {_names}",
            "record": None,
            "configured": False,
            "explanation": (
                "DANE (<a href=\"https://datatracker.ietf.org/doc/html/rfc7672\" "
                "target=\"_blank\" rel=\"noopener\">RFC 7672</a>) requires a TLSA record "
                "at the mail server's own hostname, inside a DNSSEC-signed zone. This "
                f"domain's mail is handled by {_names}, so those hostnames are the "
                "provider's, and it publishes no TLSA records for them. There is nothing "
                "the domain owner can publish to change that. Ask the provider whether it "
                "supports inbound DANE. MTA-STS is the transport protection you control."
            ),
            "details": [
                {"type": "info", "text": f"Mail is handled by {_names}, so the MX hostnames are not under this domain's control"},
                {"type": "info", "text": f"Checked {mx_checked} MX host{'s' if mx_checked != 1 else ''}: no TLSA records published by the provider"},
            ],
            "fix": None,
            "fix_records": None,
            "ttl_info": format_ttl(raw.get("ttl")),
        }

    # No TLSA, has MX
    details = [
        {"type": "warning", "text": f"Checked {mx_checked} MX host{'s' if mx_checked != 1 else ''}, but no TLSA records found"},
    ]
    if dnssec_ok:
        details.append({"type": "good", "text": "This domain is DNSSEC-signed. The zone holding each MX host must be signed too"})
    elif dnssec_ok is None:
        details.append({"type": "info", "text": "DNSSEC is also required for DANE to work. The DNSSEC check did not complete on this run"})
    else:
        details.append({"type": "info", "text": "DNSSEC is also required for DANE to work"})

    for issue in issues:
        details.append(_issue_to_detail(issue))

    fix_parts = [
        "DANE implementation requires multiple steps:<br>"
        "<strong>1.</strong> DNSSEC must be enabled and validated for your domain.<br>"
        "<strong>2.</strong> Generate a TLSA record containing the SHA-256 hash of your mail server's "
        "TLS certificate (SPKI). The record goes at <strong>_25._tcp.&lt;mx-host&gt;</strong>.<br>"
        "<strong>3.</strong> TLSA records must be updated every time you rotate your mail server's TLS certificate, "
        "or use DANE-TA (usage 2) to pin the CA certificate instead."
    ]
    if dnssec_ok is False:
        fix_parts.insert(0, "<strong>Prerequisite:</strong> DNSSEC is not enabled. DANE cannot function without it.<br><br>")

    fix = "".join(fix_parts)

    return {
        "name": "DANE",
        "status": "absent",
        "pill_label": PILL_ABSENT,
        "verdict": "No DANE TLSA records",
        "record": None,
        "configured": False,
        "explanation": (
            "DANE (<a href=\"https://datatracker.ietf.org/doc/html/rfc7672\" target=\"_blank\" rel=\"noopener\">RFC 7672</a>) uses TLSA records to let sending mail servers verify your mail "
            "server's TLS certificate through DNS, without depending on the CA infrastructure. "
            "DANE requires DNSSEC to be effective. Without it, TLSA records cannot be trusted. "
            "DANE and MTA-STS serve complementary roles for enforcing SMTP TLS."
        ),
        "details": details,
        "fix": fix,
        "fix_records": None,
        "ttl_info": format_ttl(raw.get("ttl")),
    }


# ============================================================
# DANE Deep Analysis (Prompt 10)
# ============================================================

_TLSA_USAGE = {
    0: ("PKIX-TA", "CA constraint with standard validation."),
    1: ("PKIX-EE", "End entity with CA validation."),
    2: ("DANE-TA", "Trust anchor. Specified cert trusted as CA without standard trust store."),
    3: ("DANE-EE", "End entity. Pins the exact certificate. Most common for SMTP."),
}

_TLSA_SELECTOR = {
    0: ("Full cert", "Full certificate matched."),
    1: ("SPKI", "Public key only. Recommended. Allows cert renewal without TLSA update."),
}

_TLSA_MATCHING = {
    0: ("Exact", "Exact match."),
    1: ("SHA-256", "SHA-256 hash. Recommended."),
    2: ("SHA-512", "SHA-512 hash."),
}


# ============================================================
# Nameservers
# ============================================================

def _is_subdomain(domain: str, raw: Optional[Dict] = None) -> bool:
    """True when the name is not a zone apex, so its nameservers are the
    parent zone's.

    The nameserver check records whether the name has its own SOA
    (``zone_apex``) when its NS query comes back empty, and that answer
    decides. Without it, the public suffix list does: a name is its own zone
    at the registrable domain (example.com, example.co.uk), and anything
    below that, or a public suffix itself such as gouv.fr, is not. Counting
    labels got both wrong: gouv.fr has two labels and no delegation, and
    example.co.uk has three and is a registered zone.
    """
    apex = (raw or {}).get("zone_apex")
    if apex is not None:
        return not apex
    name = (domain or "").rstrip(".").lower()
    if not name:
        return False
    org = _psl_org_domain(name)
    if org is None:
        # A listed public suffix (gouv.fr) is not its own registrable zone.
        # An unrecognized suffix is no evidence of a parent zone, so the
        # name is treated as its own.
        ext = _tld_extract(name)
        return bool(ext.suffix) and not ext.domain
    return org != name


def transform_nameservers(raw: Dict, domain: str = "") -> Dict:
    # A SERVFAIL, NoNameservers, or a timeout never produced a real answer,
    # so ns_count staying 0 here is not evidence the domain has no NS
    # records. This is what 28c644c already fixed for DNSSEC and CAA;
    # nameservers reached the same failure mode through
    # _raw_check_nameservers's generic DNSException handler and was missed.
    if raw.get("lookup_failed"):
        return _lookup_unavailable_card("Nameservers", raw, "nameserver records")

    ns_count = raw.get("ns_count", 0)
    nameservers = raw.get("nameservers", [])
    providers = raw.get("providers", [])
    networks = raw.get("networks", [])
    issues = raw.get("issues", [])
    status = _map_status(raw.get("status", "ok"))

    if ns_count == 0:
        if _is_subdomain(domain, raw):
            return {
                "name": "Nameservers",
                "status": "pass",
                "pill_label": "Inherited",
                "verdict": "Nameservers inherited from parent zone",
                "record": None,
                "explanation": (
                    "This name is not delegated as its own DNS zone, so it uses the nameservers "
                    "of its parent zone. This is normal. A name needs its own NS delegation only "
                    "when it is run as a separate DNS zone."
                ),
                "details": [
                    {"type": "info", "text": "Not a zone apex: NS records are at the parent zone level"},
                ],
                "fix": None,
                "fix_records": None,
            }

        details = []
        for issue in issues:
            details.append(_issue_to_detail(issue))

        return {
            "name": "Nameservers",
            "status": "fail",
            "pill_label": "Missing",
            "verdict": "No nameservers found",
            "record": None,
            "explanation": (
                "No nameserver records could be found for this domain. Without nameservers "
                "the domain does not resolve, so neither the website nor mail works."
            ),
            "details": details,
            "fix": "Configure NS records with your domain registrar.",
            "fix_records": None,
        }

    # Build record display
    record_lines = []
    for ns in nameservers:
        ips = []
        if ns.get("ipv4"):
            ips.extend(ns["ipv4"])
        if ns.get("ipv6"):
            ips.extend(ns["ipv6"])
        ip_str = f" ({', '.join(ips)})" if ips else ""
        record_lines.append(f"{ns['hostname']}{ip_str}")
    record = "\n".join(record_lines)

    # Details
    details = []

    # NS count. A nameserver at a private address is published but answers
    # nobody on the internet, so it is not counted as redundancy.
    unreachable = [ns for ns in nameservers if ns.get("unreachable")]
    usable = ns_count - len(unreachable)
    if unreachable:
        details.append({
            "type": "error" if usable < 2 else "warning",
            "text": (f"{usable} of {ns_count} nameservers reachable from the internet"
                     + (" (single point of failure)" if usable == 1 else "")),
        })
    elif ns_count >= 3:
        details.append({"type": "good", "text": f"{ns_count} nameservers configured (good redundancy)"})
    elif ns_count == 2:
        details.append({"type": "good", "text": "2 nameservers configured (minimum redundancy)"})
    elif ns_count == 1:
        details.append({"type": "error", "text": "Only 1 nameserver (single point of failure)"})

    # Resolution and authoritative status
    resolving = [ns for ns in nameservers if ns.get("resolves") and not ns.get("unreachable")]
    not_resolving = [ns for ns in nameservers if not ns.get("resolves")]
    if not_resolving:
        for ns in not_resolving:
            if ns.get("lookup_failed"):
                details.append({"type": "info", "text": f"{ns['hostname']}: address lookup did not complete, not checked"})
            else:
                details.append({"type": "error", "text": f"{ns['hostname']} does not resolve (lame delegation)"})
    if resolving:
        for ns in resolving:
            ip = ns.get("ipv4", [""])[0] if ns.get("ipv4") else ""
            if not ip and ns.get("ipv6"):
                ip = ns["ipv6"][0]
            ip_part = f" ({ip})" if ip else ""
            auth = ns.get("authoritative")
            rtt = ns.get("response_time_ms")
            if auth is True:
                rtt_str = f", {rtt}ms" if rtt is not None else ""
                details.append({"type": "good", "text": f"{ns['hostname']}{ip_part}: authoritative{rtt_str}"})
            elif auth is False:
                details.append({"type": "error", "text": f"{ns['hostname']}{ip_part}: not authoritative (lame delegation)"})
            else:
                # auth is None -- query failed or not attempted
                ipv4_str = ", ".join(ns.get("ipv4", []))
                ipv6_count = len(ns.get("ipv6", []))
                ip_info = ipv4_str
                if ipv6_count and not ipv4_str:
                    # IPv6 only: the address itself, not "( + 1 IPv6)".
                    ip_info = ", ".join(ns.get("ipv6", []))
                elif ipv6_count:
                    ip_info += f" + {ipv6_count} IPv6"
                if ip_info:
                    details.append({"type": "good", "text": f"{ns['hostname']} resolves ({ip_info})"})
                else:
                    details.append({"type": "good", "text": f"{ns['hostname']} resolves"})

    # SOA serial consistency
    soa_consistent = raw.get("soa_serials_consistent")
    soa_serial = raw.get("soa_serial")
    if soa_consistent is True and soa_serial is not None:
        details.append({"type": "good", "text": f"SOA serials consistent ({soa_serial})"})
    elif soa_consistent is False:
        details.append({"type": "warning", "text": "SOA serial mismatch across nameservers (zone sync issue)"})

    # Network diversity
    if len(networks) >= 2:
        details.append({"type": "good", "text": f"Network diversity: {len(networks)} distinct /24 networks"})
    elif not networks and len(raw.get("networks_v6") or []) >= 2:
        details.append({"type": "good", "text": f"Network diversity: {len(raw['networks_v6'])} distinct IPv6 /48 networks"})
    elif (networks and raw.get("networks_v6") and len(raw.get("nameservers") or []) >= 2
          and not any("same /24" in (i.get("issue") or "") or "same IPv6" in (i.get("issue") or "")
                      for i in raw.get("issues", []))):
        # One IPv4 network and IPv6 on others, with no block every
        # nameserver shares: the engine did not warn, so neither does this.
        _v6n = len(raw["networks_v6"])
        details.append({"type": "good", "text": (
            f"Network diversity: 1 /24 network and {_v6n} IPv6 /48 "
            f"network{'s' if _v6n != 1 else ''}, none shared by every nameserver")})

    # Providers
    if providers:
        if len(providers) >= 2:
            details.append({"type": "good", "text": f"Multi-provider: {', '.join(providers)}"})
        else:
            details.append({"type": "info", "text": f"Provider: {providers[0]}"})

    # IPv6
    has_ipv6 = any(ns.get("ipv6") for ns in nameservers)
    if has_ipv6:
        details.append({"type": "good", "text": "IPv6 nameserver support (AAAA records present)"})

    # Where the blocklist check used to be. This audit does not test blocklist
    # listings: Spamhaus refuses DNSBL queries from public and cloud resolvers
    # and this service runs on both, so the check never returned a result in
    # production. Rather than keep a card that assessed nothing, the pointer
    # goes here, on the DNS infrastructure card, for anyone who wants one.
    details.append({
        "type": "info",
        "text": (
            "This audit does not check blocklist listings. Blocklist operators "
            "refuse queries from cloud-hosted resolvers, so the answer would not "
            "be reliable. Check yours at check.spamhaus.org"
        ),
    })

    # Append issues (skip ones already covered by hardcoded details above)
    covered_keywords = {"only one nameserver", "lame delegation", "does not resolve"}
    for issue in issues:
        text = (issue.get("issue") or "").lower()
        if not any(kw in text for kw in covered_keywords):
            details.append(_issue_to_detail(issue))

    # Verdict
    if unreachable:
        verdict = f"{usable} of {ns_count} nameservers reachable"
    elif providers:
        verdict = ", ".join(providers)
    else:
        verdict = f"{ns_count} nameserver{'s' if ns_count != 1 else ''}"

    # A pass card carries no fix; a suggestion like adding a secondary
    # provider is an optional improvement, already listed as an info
    # detail above, not something a passing card should also be fixing.
    fix = None if status == "pass" else _first_fix(issues)

    # The serials of the servers that disagree, read from the engine's own
    # finding, which names only the servers of the provider that disagrees.
    # The plan reads whether the mismatch has already lasted.
    soa_mismatch = None
    if soa_consistent is False:
        _pairs = {}
        for issue in issues:
            m = re.search(r"different SOA serial numbers \(([^)]*)\)", issue.get("plain_english") or "")
            if m:
                _pairs = {h: int(v) for h, v in re.findall(r"([\w.-]+): (\d+)", m.group(1))}
                break
        if _pairs:
            soa_mismatch = {"serials": _pairs,
                            "persistent": _soa_mismatch_persistent(list(_pairs.values()))}

    return {
        "name": "Nameservers",
        "status": status,
        "verdict": verdict,
        "record": record,
        "soa_mismatch": soa_mismatch,
        "explanation": (
            f"Found <strong>{ns_count}</strong> nameserver{'s' if ns_count != 1 else ''} for this domain. "
            "Nameservers are authoritative for your DNS zone. They answer queries for all your "
            "DNS records. Multiple nameservers on distinct network paths reduce the risk of a "
            "single point of failure causing a full DNS outage for your domain."
        ),
        "details": details,
        "fix": fix,
        "fix_records": None,
        "ttl_info": format_ttl(raw.get("ttl")),
    }


# ============================================================
# Certificate Transparency
# ============================================================

def transform_ct(raw: Dict, domain: str) -> Dict:
    total = raw.get("total_certs", 0)
    active = raw.get("active_certs", 0)
    issuers = raw.get("issuers", [])
    wildcards = raw.get("wildcards", [])
    expiring = raw.get("expiring_soon", [])
    expired = raw.get("expired_recent", [])
    subdomains = raw.get("subdomains_found", [])
    caa_mismatches = raw.get("caa_mismatches", [])
    issues = raw.get("issues", [])
    raw_status = raw.get("status", "info")
    unavailable_reason = raw.get("unavailable_reason")

    # Query failed or data was unavailable -- distinguish from a genuine empty result
    if raw_status in ("warning", "unavailable") and total == 0:
        if unavailable_reason == "response_too_large":
            verdict = "CT log query unavailable (too many certificates)"
            explanation = (
                "The Certificate Transparency log query returned more data than could be processed. "
                "This domain has a very large number of certificates on record. "
                "Use crt.sh directly to browse certificates for this domain."
            )
            detail_text = "CT log response too large to analyze automatically"
        elif unavailable_reason in ("timeout", "timeout_cached"):
            verdict = "Not checked by this audit"
            explanation = (
                "Certificate Transparency was not assessed. This audit reads CT data from "
                "crt.sh, then from Cert Spotter, and neither answered in time. That is "
                "common for domains with thousands of certificates and says nothing about "
                "your certificates either way. Run the audit again in a few minutes, or "
                "search this domain on "
                "<a href=\"https://crt.sh\" target=\"_blank\" rel=\"noopener\">crt.sh</a>."
            )
            detail_text = (
                "crt.sh and Cert Spotter did not answer in time. This is a gap in the audit, "
                "not a finding about your domain."
            )
        else:
            verdict = "Not checked by this audit"
            explanation = (
                "Certificate Transparency was not assessed for this domain. This audit reads CT "
                "data from crt.sh, then from Cert Spotter, and neither returned a result. "
                "Nothing here reflects your domain's certificates one way or the other. Run "
                "the audit again in a few minutes, or search this domain on "
                "<a href=\"https://crt.sh\" target=\"_blank\" rel=\"noopener\">crt.sh</a>."
            )
            detail_text = (
                "This check depends on an external service that did not respond. It is a gap in "
                "the audit, not a finding about your domain."
            )
        return {
            "name": "Certificate Transparency",
            # Not "pass". Nothing about the domain was assessed, and a green
            # card for a check that never ran is the most misleading state
            # this card can be in.
            "status": "unavailable",
            "pill_label": "Not checked",
            "verdict": verdict,
            "record": None,
            "explanation": explanation,
            "details": [
                {"type": "info", "text": detail_text},
            ],
            "fix": None,
            "fix_records": None,
        }

    # No certs found (genuine empty result, not an error)
    if total == 0:
        return {
            "name": "Certificate Transparency",
            "status": "pass",
            "pill_label": "No certs",
            "verdict": "No certificates found in CT logs",
            "record": None,
            "explanation": (
                "No certificates were found in Certificate Transparency logs for this domain. "
                "This likely means the domain has never had HTTPS configured."
            ),
            "details": [
                {"type": "info", "text": "No certificates found in public CT logs"},
            ],
            "fix": None,
            "fix_records": None,
        }

    # Determine status
    status = "pass"
    pill_label = None
    if caa_mismatches:
        status = "warn"
        pill_label = "CAA mismatch"
    elif expiring:
        status = "warn"
        pill_label = "Expiring"
    elif active == 0:
        # Certificates exist in CT logs but none are currently active. A
        # domain with no valid certificate on record is not a pass.
        status = "warn"
        pill_label = "No active certs"
    else:
        pill_label = f"{active}{'+' if raw.get('partial') else ''} cert{'s' if active != 1 else ''}"

    # Verdict. A partial list (the first page of a longer one) gives a floor.
    active_txt = f"{active}+" if raw.get("partial") else str(active)
    verdict = f"{active_txt} active cert{'s' if active != 1 else ''} from {len(issuers)} issuer{'s' if len(issuers) != 1 else ''}"

    # Explanation
    explanation = (
        f"Found <strong>{total}</strong> certificate{'s' if total != 1 else ''} in Certificate Transparency logs "
        f"(<a href=\"https://datatracker.ietf.org/doc/html/rfc6962\" target=\"_blank\" rel=\"noopener\">RFC 6962</a>), of which <strong>{active}</strong> {'are' if active != 1 else 'is'} currently active. "
        "Browsers reject publicly trusted certificates that are not logged, so the logs list "
        "every such certificate issued for your domain, except names hidden behind a "
        "wildcard. Certificates from a private certificate authority never appear."
        + (f" Source: {_e(raw['source'])}." if raw.get("source") else "")
    )
    if caa_mismatches:
        explanation += (
            " <strong>Note:</strong> Some certificates were issued by CAs not listed in your CAA records. "
            "This may indicate issuance before CAA was configured, or a CAA policy gap."
        )

    # Details
    details = []
    details.append({
        "type": "good" if active else "warning",
        "text": verdict,
    })
    if raw.get("partial"):
        details.append({
            "type": "info",
            "text": (
                f"This check read the first {total} certificates found at "
                f"{_e(raw.get('source') or 'the log service')}, oldest first, and stopped "
                "before the end of the list. Newer certificates, renewals included, may "
                "be on the pages not read, so the count is a floor and expiry was not judged."
            ),
        })

    # Issuer breakdown
    issuer_parts = []
    for i in issuers[:5]:
        issuer_parts.append(f"{i['name']} ({i['count']})")
    if issuer_parts:
        details.append({"type": "info", "text": f"Issuers: {', '.join(issuer_parts)}"})

    # Doc 67: the CAA mismatch used to be written twice, once here and once
    # as the check's own issue, and the Doc 66 reorder put the two lines next
    # to each other. The engine's wording says more (audit_engine.py, the
    # caa_mismatches branch), and it arrives with the other issues below.

    # Wildcards
    if wildcards:
        details.append({"type": "info", "text": f"{len(wildcards)} wildcard certificate{'s' if len(wildcards) != 1 else ''} found"})

    # The check's own findings. They summarize what the per-certificate rows
    # below show one at a time, so they come first: the Priorities row built
    # from this card takes the first bad detail as its action, and one
    # expiring subdomain is not what the reader has to act on.
    for issue in issues:
        details.append(_issue_to_detail(issue))

    # Expiring
    for exp in expiring[:3]:
        _days = exp["days_left"]
        if _days == 0:
            _when = "Expiring today"
        else:
            _when = f"Expiring in {_days} day{'s' if _days != 1 else ''}"
        details.append({
            "type": "warning",
            "text": f"{_when}: {exp['common_name']}",
        })

    # Recently expired. The CT check has always collected these; nothing
    # displayed them.
    for exp in expired[:3]:
        details.append({
            "type": "info",
            "text": f"Expired in the last 90 days: {exp['common_name']}",
        })
    if len(expired) > 3:
        details.append({
            "type": "info",
            "text": f"{len(expired) - 3} further certificates expired in the last 90 days",
        })

    # No "consolidate your CAs" line: several issuers is normal (CDN, hosted
    # services, ACME), and the Issuers line above already lists them.

    # Subdomains
    if subdomains:
        details.append({"type": "info", "text": f"{len(subdomains)} unique subdomain{'s' if len(subdomains) != 1 else ''} discovered via CT"})

    # Fix (only for CAA mismatches)
    fix = None
    if caa_mismatches:
        mismatched_cas = ", ".join(mm["cert_issuer"] for mm in caa_mismatches[:3])
        fix = (
            f"Review certificates from <strong>{_e(mismatched_cas)}</strong>. "
            f"If these CAs should be authorized, add them to your CAA record. "
            f"If they should not be, consider requesting revocation. "
            f"Certificates issued before CAA records were in place will expire naturally."
        )

    return {
        "name": "Certificate Transparency",
        "status": status,
        "pill_label": pill_label,
        "verdict": verdict,
        "record": None,
        "explanation": explanation,
        "details": details,
        "fix": fix,
        "fix_records": None,
        # Every other Priorities row ends at a record to publish. This one
        # cannot, so the check says where the change is actually made rather
        # than sending the reader to look for a record that does not exist.
        "plan_note": ("Certificates are renewed with the certificate authority "
                      "or the host that issued them, not in DNS."),
    }




# ============================================================
# Provider Intelligence (Prompt 19)
# ============================================================

# --- Provider detection rules ---

_PROVIDER_MX_PATTERNS: List[Tuple[str, str, str]] = [
    # (substring in MX host, provider_id, category)
    (".google.com", "google_workspace", "mailbox"),
    (".googlemail.com", "google_workspace", "mailbox"),
    (".mail.protection.outlook.com", "microsoft_365", "mailbox"),
    (".pphosted.com", "proofpoint", "gateway"),
    (".mimecast.com", "mimecast", "gateway"),
    (".barracudanetworks.com", "barracuda", "gateway"),
    (".zoho.com", "zoho", "mailbox"),
    (".protonmail.ch", "protonmail", "mailbox"),
    (".fastmail.com", "fastmail", "mailbox"),
]

_PROVIDER_SPF_PATTERNS: List[Tuple[str, str, str]] = [
    ("include:_spf.google.com", "google_workspace", "mailbox"),
    ("include:spf.protection.outlook.com", "microsoft_365", "mailbox"),
    ("include:pphosted.com", "proofpoint", "gateway"),
    ("include:_netblocks.mimecast.com", "mimecast", "gateway"),
    ("include:spf.barracudanetworks.com", "barracuda", "gateway"),
    ("include:zoho.com", "zoho", "mailbox"),
    ("include:_spf.protonmail.ch", "protonmail", "mailbox"),
    ("include:spf.messagingengine.com", "fastmail", "mailbox"),
    ("include:amazonses.com", "amazon_ses", "sending"),
    # Sending services
    ("include:sendgrid.net", "sendgrid", "sending"),
    ("include:servers.mcsv.net", "mailchimp", "sending"),
    ("include:mailgun.org", "mailgun", "sending"),
    ("include:mandrillapp.com", "mandrill", "sending"),
    ("include:hubspot.com", "hubspot", "sending"),
    ("include:_spf.salesforce.com", "salesforce", "sending"),
    ("include:mail.zendesk.com", "zendesk", "sending"),
    ("include:email.freshdesk.com", "freshdesk", "sending"),
    ("include:ccsend.com", "constant_contact", "sending"),
    ("include:_spf.createsend.com", "campaign_monitor", "sending"),
]

_PROVIDER_DKIM_SELECTORS: Dict[str, Tuple[str, str]] = {
    "google": ("google_workspace", "mailbox"),
    "selector1": ("microsoft_365", "mailbox"),
    "selector2": ("microsoft_365", "mailbox"),
    "s1": ("sendgrid", "sending"),
    "s2": ("sendgrid", "sending"),
    "k1": ("mailchimp", "sending"),
    "k2": ("mailchimp", "sending"),
    "k3": ("mailchimp", "sending"),
    "mandrill": ("mandrill", "sending"),
    "hubspot": ("hubspot", "sending"),
    "salesforce": ("salesforce", "sending"),
    "zendesk1": ("zendesk", "sending"),
    "zendesk2": ("zendesk", "sending"),
    "protonmail": ("protonmail", "mailbox"),
    "fm1": ("fastmail", "mailbox"),
    "fm2": ("fastmail", "mailbox"),
    "fm3": ("fastmail", "mailbox"),
}

# Capabilities: True or False only where a vendor page (URL beside the value)
# or a direct DNS check says so; None renders as "Not known". Doc 46 found
# values here with no source, among them Google DKIM auto-rotation.
_PROVIDER_META: Dict[str, Dict] = {
    "google_workspace": {
        "name": "Google Workspace",
        "category": "mailbox",
        "capabilities": {
            "dkim_2048": True,  # https://knowledge.workspace.google.com/admin/security/set-up-dkim
            "dkim_auto_rotation": None,
            "arc": None,
            "mta_sts": True,  # https://knowledge.workspace.google.com/admin/gmail/advanced/about-mta-sts-and-tls-reporting
            "tls_rpt": True,  # https://knowledge.workspace.google.com/admin/gmail/advanced/about-mta-sts-and-tls-reporting
            "dane": False,  # DNS check 2026-09-13: no TLSA at _25._tcp of smtp.google.com, aspmx.l.google.com; google.com unsigned
            "bimi": True,  # https://knowledge.workspace.google.com/admin/security/set-up-bimi
        },
        "guidance": [
            {
                "topic": "DKIM",
                "text": (
                    "Google Workspace supports 2048-bit DKIM. Enable in "
                    "Admin Console > Apps > Google Workspace > Gmail > Authenticate Email."
                ),
            },
            {
                "topic": "DMARC",
                "text": (
                    "Google's rollout guide starts at p=none with rua= and moves up only "
                    "after the reports show every legitimate sender aligning."
                ),
            },
            {
                "topic": "Known issue",
                "text": (
                    "Google rewrites the envelope sender for forwarded mail, which can "
                    "break SPF alignment. DKIM is the more reliable alignment mechanism."
                ),
            },
        ],
    },
    "microsoft_365": {
        "name": "Microsoft 365",
        "category": "mailbox",
        "capabilities": {
            "dkim_2048": True,  # https://learn.microsoft.com/en-us/defender-office-365/email-authentication-dkim-configure
            "dkim_auto_rotation": True,  # https://learn.microsoft.com/en-us/defender-office-365/email-authentication-dkim-configure
            "arc": True,  # https://learn.microsoft.com/exchange/reference/sender-rewriting-scheme
            "mta_sts": True,  # https://learn.microsoft.com/exchange/security-and-compliance/enhance-mail-flow-using-strict-transport-security
            "tls_rpt": True,  # https://learn.microsoft.com/exchange/security-and-compliance/how-dane-secures-email
            "dane": True,  # https://learn.microsoft.com/exchange/security-and-compliance/how-dane-secures-email
            "bimi": None,
        },
        "guidance": [
            {
                "topic": "DKIM",
                "text": (
                    "Enable DKIM signing in Microsoft Defender portal > Email & collaboration > Policies & rules > Threat policies > Email authentication settings > DKIM. "
                    "Both selector1 and selector2 should be published."
                ),
            },
            {
                "topic": "DMARC",
                "text": (
                    "Microsoft 365 sends aggregate reports and no failure reports. For a "
                    "custom domain the DMARC record lives at your DNS host, not in the "
                    "admin center."
                ),
            },
            {
                "topic": "Known issue",
                "text": (
                    "Microsoft alternates between selector1 and selector2 on rotation; "
                    "both CNAMEs must stay published."
                ),
            },
        ],
    },
    "proofpoint": {
        "name": "Proofpoint",
        "category": "gateway",
        "capabilities": {
            "dkim_2048": None,
            "dkim_auto_rotation": None,
            "arc": None,
            "mta_sts": None,
            "tls_rpt": None,
            "dane": False,  # DNS check 2026-09-13: no TLSA at _25._tcp of pphosted.com MX hosts
            "bimi": None,
        },
        "guidance": [
            {
                "topic": "Gateway",
                "text": (
                    "Proofpoint acts as a mail gateway. DMARC alignment depends on "
                    "Proofpoint's configuration of envelope sender and DKIM signing."
                ),
            },
            {
                "topic": "SPF efficiency",
                "text": (
                    "Proofpoint's macro-based SPF "
                    "(%{ir}.%{v}.%{d}.spf.has.pphosted.com) is efficient, "
                    "using only 1 DNS lookup regardless of IP count."
                ),
            },
        ],
    },
    "mimecast": {
        "name": "Mimecast",
        "category": "gateway",
        "capabilities": {
            "dkim_2048": True,  # https://mimecastsupport.zendesk.com/hc/en-us/articles/34000340541587
            "dkim_auto_rotation": None,
            "arc": None,
            "mta_sts": True,  # https://mimecastsupport.zendesk.com/hc/en-us/articles/34000614911635
            "tls_rpt": True,  # https://mimecastsupport.zendesk.com/hc/en-us/articles/34000414937491
            "dane": False,  # DNS check 2026-09-13: mimecast.com unsigned, no TLSA at _25._tcp of *-smtp-inbound-1
            "bimi": None,
        },
        "guidance": [
            {
                "topic": "Gateway",
                "text": (
                    "Mimecast acts as a mail gateway. Ensure DKIM signing is "
                    "configured in Mimecast to maintain alignment through the gateway."
                ),
            },
        ],
    },
    "barracuda": {
        "name": "Barracuda",
        "category": "gateway",
        "capabilities": {
            "dkim_2048": None,
            "dkim_auto_rotation": None,
            "arc": None,
            "mta_sts": None,
            "tls_rpt": None,
            "dane": False,  # DNS check 2026-09-13: no TLSA at _25._tcp of ess.barracudanetworks.com MX hosts; zone unsigned
            "bimi": None,
        },
        "guidance": [
            {
                "topic": "Gateway",
                "text": (
                    "Barracuda acts as a mail gateway. Verify DKIM signing "
                    "is configured to preserve alignment."
                ),
            },
        ],
    },
    "zoho": {
        "name": "Zoho Mail",
        "category": "mailbox",
        "capabilities": {
            "dkim_2048": True,  # https://www.zoho.com/mail/help/adminconsole/dkim-configuration.html
            "dkim_auto_rotation": None,
            "arc": None,
            "mta_sts": None,
            "tls_rpt": None,
            "dane": False,  # DNS check 2026-09-13: no TLSA at _25._tcp of mx.zoho.com, mx2.zoho.com; zoho.com unsigned
            "bimi": True,  # https://www.zoho.com/mail/whats-new.html
        },
        "guidance": [
            {
                "topic": "DKIM",
                "text": (
                    "Zoho supports 2048-bit DKIM. Enable in Zoho Mail Admin > "
                    "Email Authentication > DKIM."
                ),
            },
        ],
    },
    "protonmail": {
        "name": "Proton Mail",
        "category": "mailbox",
        "capabilities": {
            "dkim_2048": True,  # https://proton.me/support/anti-spoofing-custom-domain
            "dkim_auto_rotation": True,  # https://proton.me/support/anti-spoofing-custom-domain
            "arc": None,
            "mta_sts": None,
            "tls_rpt": None,
            "dane": True,  # https://proton.me/blog/security-updates-2019 and DNS check 2026-09-13: TLSA at mail.protonmail.ch
            "bimi": None,
        },
        "guidance": [
            {
                "topic": "DKIM",
                "text": (
                    "Proton Mail automatically manages DKIM signing with "
                    "2048-bit keys for custom domains."
                ),
            },
        ],
    },
    "fastmail": {
        "name": "Fastmail",
        "category": "mailbox",
        "capabilities": {
            "dkim_2048": None,
            "dkim_auto_rotation": None,
            "arc": True,  # https://www.fastmail.help/hc/en-us/articles/1500000280461-Sender-authentication
            "mta_sts": None,
            "tls_rpt": None,
            "dane": False,  # DNS check 2026-09-13: no TLSA at _25._tcp of in1-smtp.messagingengine.com; zone unsigned
            "bimi": True,  # https://www.fastmail.help/hc/en-us/articles/7002542139663-Using-BIMI-in-Fastmail
        },
        "guidance": [
            {
                "topic": "DKIM",
                "text": (
                    "Fastmail automatically manages DKIM keys (fm1, fm2, fm3 selectors) "
                    "and supports automatic key rotation."
                ),
            },
        ],
    },
    "amazon_ses": {
        "name": "Amazon SES",
        "category": "sending",
        "capabilities": {
            "dkim_2048": None,
            "dkim_auto_rotation": None,
            "arc": None,
            "mta_sts": None,
            "tls_rpt": None,
            "dane": None,
            "bimi": None,
        },
        "guidance": [
            {
                "topic": "DKIM",
                "text": (
                    "Amazon SES uses Easy DKIM with automatic 2048-bit key rotation. "
                    "Enable in SES Console > Verified Identities > Authentication."
                ),
            },
        ],
    },
    "sendgrid": {
        "name": "SendGrid",
        "category": "sending",
        "capabilities": {
            "dkim_2048": None,
            "dkim_auto_rotation": None,
            "arc": None,
            "mta_sts": None,
            "tls_rpt": None,
            "dane": None,
            "bimi": None,
        },
        "guidance": [
            {
                "topic": "DKIM",
                "text": (
                    "SendGrid supports automated domain authentication with DKIM. "
                    "Configure in Settings > Sender Authentication."
                ),
            },
        ],
    },
    "mailchimp": {
        "name": "Mailchimp",
        "category": "sending",
        "capabilities": {
            "dkim_2048": None,
            "dkim_auto_rotation": None,
            "arc": None,
            "mta_sts": None,
            "tls_rpt": None,
            "dane": None,
            "bimi": None,
        },
        "guidance": [
            {
                "topic": "DKIM",
                "text": (
                    "Mailchimp requires domain authentication for sending from your domain. "
                    "It publishes two DKIM CNAMEs, k2._domainkey and k3._domainkey, pointing "
                    "to dkim2.mcsv.net and dkim3.mcsv.net. Set it up under Domains in your "
                    "Mailchimp account settings."
                ),
            },
        ],
    },
    "mailgun": {
        "name": "Mailgun",
        "category": "sending",
        "capabilities": {
            "dkim_2048": None,
            "dkim_auto_rotation": None,
            "arc": None,
            "mta_sts": None,
            "tls_rpt": None,
            "dane": None,
            "bimi": None,
        },
        "guidance": [],
    },
    "mandrill": {
        "name": "Mandrill",
        "category": "sending",
        "capabilities": {
            "dkim_2048": None,
            "dkim_auto_rotation": None,
            "arc": None,
            "mta_sts": None,
            "tls_rpt": None,
            "dane": None,
            "bimi": None,
        },
        "guidance": [],
    },
    "hubspot": {
        "name": "HubSpot",
        "category": "sending",
        "capabilities": {
            "dkim_2048": None,
            "dkim_auto_rotation": None,
            "arc": None,
            "mta_sts": None,
            "tls_rpt": None,
            "dane": None,
            "bimi": None,
        },
        "guidance": [],
    },
    "salesforce": {
        "name": "Salesforce",
        "category": "sending",
        "capabilities": {
            "dkim_2048": None,
            "dkim_auto_rotation": None,
            "arc": None,
            "mta_sts": None,
            "tls_rpt": None,
            "dane": None,
            "bimi": None,
        },
        "guidance": [],
    },
    "zendesk": {
        "name": "Zendesk",
        "category": "sending",
        "capabilities": {
            "dkim_2048": None,
            "dkim_auto_rotation": None,
            "arc": None,
            "mta_sts": None,
            "tls_rpt": None,
            "dane": None,
            "bimi": None,
        },
        "guidance": [],
    },
    "freshdesk": {
        "name": "Freshdesk",
        "category": "sending",
        "capabilities": {
            "dkim_2048": None,
            "dkim_auto_rotation": None,
            "arc": None,
            "mta_sts": None,
            "tls_rpt": None,
            "dane": None,
            "bimi": None,
        },
        "guidance": [],
    },
    "constant_contact": {
        "name": "Constant Contact",
        "category": "sending",
        "capabilities": {
            "dkim_2048": None,
            "dkim_auto_rotation": None,
            "arc": None,
            "mta_sts": None,
            "tls_rpt": None,
            "dane": None,
            "bimi": None,
        },
        "guidance": [],
    },
    "campaign_monitor": {
        "name": "Campaign Monitor",
        "category": "sending",
        "capabilities": {
            "dkim_2048": None,
            "dkim_auto_rotation": None,
            "arc": None,
            "mta_sts": None,
            "tls_rpt": None,
            "dane": None,
            "bimi": None,
        },
        "guidance": [],
    },
}

_CATEGORY_LABELS = {
    "mailbox": "Email Provider",
    "gateway": "Security Gateway",
    "sending": "Sending Service",
}

_FEATURE_LABELS = {
    "dkim_2048": "DKIM 2048-bit",
    "dkim_auto_rotation": "DKIM auto-rotation",
    "arc": "ARC (forwarding)",
    "mta_sts": "MTA-STS",
    "tls_rpt": "TLS-RPT",
    "dane": "DANE",
    "bimi": "BIMI",
}


def _detect_providers(raw_results: Dict) -> Dict[str, Dict]:
    """Detect email providers from MX, SPF, and DKIM data.

    Returns dict of provider_id -> {source: set of detection sources}.
    """
    detected: Dict[str, Dict] = {}

    def _add(pid: str, source: str, category: str):
        if pid not in detected:
            detected[pid] = {"sources": set(), "category": category}
        detected[pid]["sources"].add(source)

    # MX records
    mx_raw = raw_results.get("mx", {})
    mx_records = mx_raw.get("records", []) or []
    for rec in mx_records:
        host = rec.split()[-1].lower() if rec else ""
        for pattern, pid, cat in _PROVIDER_MX_PATTERNS:
            if pattern in host:
                _add(pid, "MX", cat)

    # SPF record
    spf_raw = raw_results.get("spf", {})
    spf_record = (spf_raw.get("record") or "").lower()
    for pattern, pid, cat in _PROVIDER_SPF_PATTERNS:
        if pattern in spf_record:
            _add(pid, "SPF", cat)

    # Also check for Proofpoint macro-based SPF
    if "pphosted.com" in spf_record:
        _add("proofpoint", "SPF", "gateway")

    # DKIM selectors
    dkim_raw = raw_results.get("dkim", {})
    found_selectors = dkim_raw.get("found_selectors", []) or []
    for sel in found_selectors:
        sel_name = (sel.get("selector") or "").lower()
        if sel_name in _PROVIDER_DKIM_SELECTORS:
            pid, cat = _PROVIDER_DKIM_SELECTORS[sel_name]
            # selector1/selector2 count for Microsoft only on a CNAME into its
            # namespace, or when MX or SPF above already found it. A TXT key
            # under that name is evidence against Microsoft, not for it.
            if (pid == "microsoft_365" and pid not in detected
                    and not _is_microsoft_dkim_cname(sel.get("cname_target"))):
                continue
            _add(pid, "DKIM", cat)
        # Amazon SES pattern: selectors containing "ses"
        if "ses" in sel_name and "amazon_ses" not in detected:
            _add("amazon_ses", "DKIM", "sending")

    return detected


def _feature_state(card_status: str) -> str:
    """Scorecard state for one protocol card.

    A warn card is published and working but weak (MTA-STS in testing mode,
    a TLS-RPT record with a problem). It used to read "no", so dns-audit.com,
    which publishes an MTA-STS policy in testing mode, was told the feature
    was not enabled. Only a missing record is "no"; a broken one is
    "broken".
    """
    if card_status == "pass":
        return "yes"
    if card_status == "warn":
        return "partial"
    if card_status == "fail":
        return "broken"
    if card_status == "absent":
        return "no"
    return "unknown"


def _check_domain_features(raw_results: Dict, checks: List[Dict]) -> Dict[str, str]:
    """Check which security features the domain has enabled.

    Returns feature_id -> "yes" | "partial" | "broken" | "no" | "unknown"
    (or "n/a").
    """
    result = {}
    check_map = {(c.get("name") or "").upper(): c for c in checks}

    # DKIM 2048-bit: check if any found key is >= 2048 bits.
    #
    # Live keys only. A revoked selector (empty p=, RFC 6376 3.6.1) yields no
    # bit length, so counting one as "has DKIM" scored the domain "no" on this
    # row: an assertion that its keys fall short of 2048 bits, about a domain
    # with no keys. google.com published five revoked selectors and nothing
    # live, and this row contradicted its own DKIM card two sections above.
    dkim_raw = raw_results.get("dkim", {})
    # Keys receivers can use only: a 2048-bit key they ignore (h=sha1, a
    # repeated tag) is not a 2048-bit key in use.
    found_selectors = _usable_dkim_selectors(
        dkim_raw.get("found_selectors", []) or []
    )
    has_2048 = False
    has_any_dkim = bool(found_selectors)
    for sel in found_selectors:
        rec = sel.get("record", "")
        if rec:
            analysis = analyze_dkim_key_strength(rec)
            if analysis.get("key_bits", 0) >= 2048:
                has_2048 = True
                break
    if has_any_dkim:
        result["dkim_2048"] = "yes" if has_2048 else "no"
    else:
        result["dkim_2048"] = "unknown"

    # DKIM auto-rotation: cannot determine from DNS alone
    result["dkim_auto_rotation"] = "unknown"

    # ARC: cannot determine from DNS alone (header-based)
    result["arc"] = "n/a"

    # MTA-STS
    mta_sts_check = check_map.get("MTA-STS", {})
    mta_sts_status = mta_sts_check.get("status", "")
    result["mta_sts"] = _feature_state(mta_sts_status)

    # TLS-RPT
    tls_rpt_check = check_map.get("TLS-RPT", {})
    tls_rpt_status = tls_rpt_check.get("status", "")
    result["tls_rpt"] = _feature_state(tls_rpt_status)

    # DANE
    dane_check = check_map.get("DANE", {})
    dane_status = dane_check.get("status", "")
    result["dane"] = _feature_state(dane_status)

    # BIMI
    bimi_check = check_map.get("BIMI", {})
    bimi_status = bimi_check.get("status", "")
    result["bimi"] = _feature_state(bimi_status)

    return result


def _build_provider_intelligence(
    raw_results: Dict, checks: List[Dict]
) -> Optional[Dict]:
    """Build provider intelligence data for the frontend.

    Identifies what email platform/provider the domain uses and provides
    provider-specific guidance, detection sources, and a security scorecard.

    Returns None if no providers are detected.
    """
    detected = _detect_providers(raw_results)
    if not detected:
        return None

    domain_features = _check_domain_features(raw_results, checks)

    # Separate into primary (mailbox/gateway) and sending services
    primary_providers = []
    sending_services = []

    for pid, info in detected.items():
        meta = _PROVIDER_META.get(pid)
        if not meta:
            continue

        category = meta["category"]
        sources = sorted(info["sources"])

        # Build scorecard for this provider
        scorecard = []
        caps = meta.get("capabilities", {})
        for feat_id, feat_label in _FEATURE_LABELS.items():
            # None is "not known": a capability no vendor page was found for.
            provider_supports = caps.get(feat_id)
            domain_status = domain_features.get(feat_id, "unknown")

            scorecard.append({
                "feature": feat_label,
                "provider_supports": provider_supports,
                "domain_status": domain_status,
            })

        provider_data = {
            "id": pid,
            "name": meta["name"],
            "category": category,
            "category_label": _CATEGORY_LABELS.get(category, category),
            "detected_via": sources,
            "guidance": meta.get("guidance", []),
            "scorecard": scorecard,
        }

        if category in ("mailbox", "gateway"):
            primary_providers.append(provider_data)
        else:
            sending_services.append(provider_data)

    if not primary_providers and not sending_services:
        return None

    # Detect gateway + upstream pattern (e.g., Proofpoint + Google Workspace)
    gateway_upstream = None
    gateways = [p for p in primary_providers if p["category"] == "gateway"]
    mailboxes = [p for p in primary_providers if p["category"] == "mailbox"]
    if gateways and mailboxes:
        gateway_upstream = {
            "gateway": gateways[0]["name"],
            "upstream": mailboxes[0]["name"],
            "note": (
                f"{gateways[0]['name']} is routing mail to {mailboxes[0]['name']}. "
                f"DKIM signing and SPF alignment must be configured at both layers."
            ),
        }

    return {
        "primary_providers": primary_providers,
        "sending_services": sending_services,
        "gateway_upstream": gateway_upstream,
    }


# ============================================================
# APRF (draft standard), informational only
# ============================================================

# Opens every full card state, and the expanded web view of the not
# published line. It states facts about provider support that go stale:
# tests/test_aprf.py warns (never fails) 90 days after APRF_NOTE_REVIEWED,
# and the fix is to recheck support, then update the note and this date
# together.
APRF_NOTE_REVIEWED = "2026-10-09"
APRF_NOTE = (
    "APRF is a working group draft, not yet a standard. A mail provider "
    "that supports it sends you a daily report on how much of your mail "
    "reached the inbox and how recipients reacted to it. As of October 2026, "
    "only Comcast sends these reports, in beta, and only for mail delivered "
    "to Comcast addresses. This check is for information and does not affect "
    "your results."
)
APRF_TITLE = "APRF (draft standard)"
# Not published is the state for nearly every domain, so it renders as this
# one collapsed line instead of a full card, on the web and in the PDF.
APRF_NONE_LINE = "APRF, a draft reporting standard, is not published for this domain."

_APRF_IGNORED_REASONS: Dict[Any, str] = {
    "v_tag": "its v tag is missing or is not APRFv1",
    "no_rua": "its rua tag has no mailto destination",
}


def _aprf_list(items: List[str]) -> str:
    items = list(items)
    if len(items) <= 1:
        return "".join(items)
    return ", ".join(items[:-1]) + " and " + items[-1]


def _aprf_card(state: str, pill: str, verdict: str, paragraphs: List[str],
               record: Optional[str] = None, location: Optional[str] = None) -> Dict:
    return {
        "name": "APRF",
        "plain_name": APRF_TITLE,
        # Not a new status string: "absent" is the existing neutral grey. The
        # card never enters checks, so no count reads it either way.
        "status": "absent",
        "informational": True,
        "aprf_state": state,
        "pill_label": pill,
        "verdict": verdict,
        "what_this_is": APRF_NOTE,
        "paragraphs": paragraphs,
        "explanation": "<br><br>".join([_e(p) for p in paragraphs] + [ARTICLE_APRF]),
        "record": record,
        "record_location": location,
        "configured": state == "published",
        "details": [],
        "fix": None,
        "fix_records": None,
    }


def transform_aprf(raw: Dict, domain: str, non_mail: bool = False) -> Dict:
    """The APRF card. Informational in every state: no fix, no plan row.

    non_mail: the domain sends no mail (null SPF, or null MX with no sending
    SPF), so with no record there is nothing to advise.
    """
    if raw.get("lookup_failed"):
        card = _lookup_unavailable_card("APRF", raw, "APRF record")
        card.update({
            "plain_name": APRF_TITLE,
            "informational": True,
            "aprf_state": "unavailable",
            "what_this_is": APRF_NOTE,
            "paragraphs": [re.sub(r"<[^>]+>", "", card["explanation"])],
        })
        card["explanation"] += "<br><br>" + ARTICLE_APRF
        return card

    records = raw.get("records") or []
    paragraphs: List[str] = []
    if not records and non_mail:
        paragraphs.append(
            "No APRF record found. This domain sends no mail, so there is "
            "nothing for a provider to report on and no record to add."
        )
        state, pill, verdict = "none", PILL_NOT_APPLICABLE, "This domain sends no mail"
        record = location = None
    elif not records:
        # The same advice as the article: worth adding when the domain signs
        # its own mail, pointless when a service signs with its own domain.
        paragraphs.append(
            "No APRF record found. You aren't missing anything yet. If your mail "
            "is signed with your own domain, adding the record takes a few "
            "minutes and does no harm. If an email service signs it with the "
            "service's own domain, a record on your domain would never be read."
        )
        state, pill, verdict = "none", "Not published", "No APRF record found"
        record = location = None
    else:
        valid = [r for r in records if r.get("valid")]
        # One sentence per distinct record: a wildcard and a bare name that
        # publish the same text are one setup, not two findings.
        groups: Dict[str, List[Dict]] = {}
        for r in records:
            groups.setdefault(r["record"], []).append(r)
        for same in groups.values():
            r = same[0]
            where = _aprf_list([x["location"] for x in same])
            if r.get("valid"):
                text = (f"An APRF record is published at {where}. "
                        f"Reports go to {_aprf_list(r['rua'])}.")
                skipped = r.get("rua_unprefixed") or []
                if skipped:
                    one = len(skipped) == 1
                    text += (f" Providers skip {_aprf_list(skipped)}, which "
                             + ("has no mailto prefix. Writing it as " if one
                                else "have no mailto prefix. Writing them as ")
                             + ",".join(f"mailto:{a}" for a in skipped)
                             + " would fix that.")
                if r.get("sdi"):
                    text += f" The record sets sdi to {r['sdi']}."
            else:
                reason = _APRF_IGNORED_REASONS.get(r.get("ignored_reason"), "it breaks a rule of the draft")
                text = (f"A record exists at {where}, but a provider "
                        f"following the draft would ignore it because {reason}.")
                bare = r.get("rua_unprefixed") or []
                if r.get("ignored_reason") == "no_rua" and bare:
                    text += (" Writing it as rua="
                             + ",".join(f"mailto:{a}" for a in bare) + " would fix that.")
            paragraphs.append(text)
        if valid:
            paragraphs.append(
                f"Reports cover only mail signed with DKIM as {domain}. If an "
                "email service signs your mail with its own domain, reports for "
                "that mail go to the service, not to you."
            )
            for dest in raw.get("destinations") or []:
                lead = (f"Reports are set to go to {dest['address']}, which is on "
                        "a different domain.")
                if dest.get("check_failed"):
                    paragraphs.append(
                        f"{lead} The lookup for a record there allowing reports "
                        f"for {domain} did not complete, so this was not checked.")
                elif dest.get("authorized"):
                    paragraphs.append(
                        f"{lead} That domain publishes a record allowing reports "
                        f"for {domain}.")
                else:
                    paragraphs.append(
                        f"{lead} Under the draft, that domain should publish a "
                        f"record allowing reports for {domain}. None was found, so "
                        "providers may not send reports there.")
            total = raw.get("destinations_total", 0)
            shown = len(raw.get("destinations") or [])
            if total > shown:
                paragraphs.append(
                    f"Only the first {shown} of {total} destinations on other "
                    "domains were checked.")
            state, pill = "published", "Published"
            winner = valid[0]
            verdict = f"Published at {winner['location']}"
        else:
            state, pill = "ignored", "Ignored"
            winner = records[0]
            verdict = "Record found, but providers would ignore it"
        record, location = winner["record"], winner["location"]

    skipped = raw.get("selectors_skipped")
    if non_mail and not records:
        pass  # no DKIM keys are expected, so there is no selector gap to report
    elif skipped == "dkim_incomplete":
        paragraphs.append("Selector specific records were not checked, because "
                          "the DKIM check did not finish.")
    elif skipped == "no_live_selectors":
        paragraphs.append("Selector specific records were not checked, because "
                          "the DKIM check found no live selectors.")
    elif raw.get("selectors_total", 0) > len(raw.get("selectors_checked") or []):
        paragraphs.append(
            f"Selector specific records were checked for the first "
            f"{len(raw['selectors_checked'])} of {raw['selectors_total']} DKIM selectors.")

    card = _aprf_card(state, pill, verdict, paragraphs, record, location)
    if state == "none":
        card["collapsed_line"] = APRF_NONE_LINE
    return card
