"""The records each plan row asks for, and the change set built from them.

A plan row used to carry a record only when it was about DMARC. Every
other row said what to do in words, and the reader had to work out the
record. This module gives SPF, DKIM, MTA-STS, TLS-RPT and BIMI rows the
same thing: a list of records, each with its type, its name and its exact
value. When DNS does not tell us the value (a new DKIM key, the include a
sending service hands out, a certificate URL), the value is None and
``value_from`` says in plain words who has it.

``build_change_set`` turns the rows into one ordered list: every record in
plan order, with the edits several rows make to the same record folded
into one value, so following the list top to bottom never undoes a step.

Each record is a dict:

    op          "add", "replace", "delete" or "file" (a file served over
                HTTPS, which MTA-STS needs beside its TXT record)
    type        "TXT", "CNAME", "MX", "A or CNAME", or "Policy file"
    host        the full name, or the URL for a policy file
    value       the exact value, or None when it has to come from someone else
    value_from  who supplies the value, when value is None
    note        what to check before or after publishing it
    by          who publishes it, when that is not the domain's owner
    current     the value published now, for a replace or a delete
    placeholder True when the value holds RUA_PLACEHOLDER, an address the
                owner must replace before publishing
    enforcing   True when publishing it makes receivers act on mail that
                fails DMARC (a stricter p=, sp= or np=)

and, while the plan is being built, an ``edit`` that says how the value
was derived from the published record, so that two rows editing one
record can be merged. ``build_change_set`` removes it.
"""
import re

import spf_syntax
from spf_recursive import term_breadth
from datetime import datetime, timezone
from typing import Callable, Dict, List, Optional


# SPF includes the mailbox providers publish for their own outbound mail.
# Only providers the MX card names, and only the include each one
# documents for every tenant.
SPF_PROVIDER_INCLUDES = {
    "Google Workspace": "include:_spf.google.com",
    "Microsoft 365": "include:spf.protection.outlook.com",
}

SPF_LOOKUP_LIMIT = 10

# SPF terms that cost a DNS lookup (RFC 7208 section 4.6.4).
_SPF_LOOKUP_TERMS = ("include", "a", "mx", "ptr", "exists", "redirect")


# A report address this audit cannot know. It is never a working mailbox:
# the owner swaps it for their own before publishing, and the page and the
# PDF flag every record that still holds it.
RUA_PLACEHOLDER = "REPLACE-WITH-YOUR-ADDRESS"


def rua_placeholder(domain: str) -> str:
    return f"mailto:{RUA_PLACEHOLDER}@{domain}"


def has_placeholder(value: Optional[str]) -> bool:
    return bool(value and RUA_PLACEHOLDER in value)


def record(op: str, rtype: str, host: str, value: Optional[str] = None,
           value_from: Optional[str] = None, note: Optional[str] = None,
           by: Optional[str] = None, edit: Optional[Dict] = None,
           current: Optional[str] = None, enforcing: bool = False) -> Dict:
    out: Dict[str, object] = {"op": op, "type": rtype, "host": host, "value": value,
           "value_from": value_from if value is None else None, "note": note}
    if by:
        out["by"] = by
    if current:
        out["current"] = current
    if has_placeholder(value):
        out["placeholder"] = True
    if enforcing:
        out["enforcing"] = True
    if edit:
        out["edit"] = edit
    return out


# ------------------------------------------------------------------
# Tag lists (DKIM, TLS-RPT, MTA-STS, BIMI records)
# ------------------------------------------------------------------

def parse_tags(rec: Optional[str]) -> List[tuple]:
    """A tag=value; record as (tag, value) pairs, in order, tag lowercased."""
    pairs = []
    for part in (rec or "").split(";"):
        part = part.strip()
        if "=" not in part:
            continue
        k, _, v = part.partition("=")
        pairs.append((k.strip().lower(), v.strip()))
    return pairs


def dmarc_repair(rec: Optional[str]) -> Optional[str]:
    """A DMARC record with its mechanical faults taken out: characters
    receivers cannot parse (a non-breaking space) become ordinary spaces, a
    duplicated tag keeps its first value, and an sp or np that is not a
    policy word is dropped. None when neither fault is there,
    or when what is left is still not a record (no v=DMARC1 first, no p=)."""
    text = rec or ""
    clean = "".join(c if (" " <= c <= "~") else " " for c in text)
    pairs, seen, dropped = [], set(), False
    for k, v in parse_tags(clean):
        if k in seen or (k in ("sp", "np")
                         and v.lower() not in ("none", "quarantine", "reject")):
            dropped = True
            continue
        seen.add(k)
        pairs.append((k, v))
    if not dropped and clean == text:
        return None
    if not pairs or pairs[0] != ("v", "DMARC1") or "p" not in seen:
        return None
    return "; ".join(f"{k}={v}" for k, v in pairs)


def edit_tag_list(rec: Optional[str], set_tags: Optional[Dict[str, str]] = None,
                  remove=(), first: Optional[str] = None) -> Optional[str]:
    """The record with only the named tags changed, in its own order.

    A tag being set that the record lacks goes at the end. ``first`` moves
    that tag to the front (v= in DKIM, RFC 6376 section 3.6.1).
    """
    if not rec:
        return None
    set_tags = {k.lower(): v for k, v in (set_tags or {}).items()}
    drop = {t.lower() for t in remove}
    pairs = []
    for k, v in parse_tags(rec):
        if k in drop:
            continue
        if k in set_tags:
            v = set_tags.pop(k)
        pairs.append((k, v))
    pairs.extend(set_tags.items())
    if first:
        pairs.sort(key=lambda kv: kv[0] != first)
    return "; ".join(f"{k}={v}" for k, v in pairs)


# ------------------------------------------------------------------
# SPF
# ------------------------------------------------------------------

def spf_lookup_terms(rec: str) -> int:
    """Terms in the record itself that cost a lookup. Includes nest, so the
    real count can only be higher."""
    n = 0
    for term in rec.split()[1:]:
        name = re.split(r"[:/=]", term.lstrip("+-~?").lower(), maxsplit=1)[0]
        if name in _SPF_LOOKUP_TERMS:
            n += 1
    return n


def _is_all(term: str) -> bool:
    return term.lstrip("+-~?").lower() == "all"


def spf_is_open(rec: str) -> bool:
    """True when a term of the record itself authorizes every server: +all,
    a bare all, or a /0 range, read up to the first all (RFC 7208 section
    5.1). What an include reaches is not visible from the text."""
    for term in rec.split()[1:]:
        if term_breadth(term) == "all":
            return True
        if _is_all(term):
            return False
    return False


def spf_replace_all(rec: str, qualifier: str = "~") -> Optional[str]:
    """The record with its effective all set to ``qualifier``all, or None
    when that all is already -all or ~all (or there is none).

    Only the first all is evaluated (RFC 7208 section 5.1), so only it is
    rewritten and any later all is dropped: "v=spf1 +all -all" used to come
    back as "v=spf1 ~all -all", and "-all +all" as "-all ~all".
    """
    first = _first_all(rec)
    if first not in ("+all", "?all"):
        return None
    out: List[str] = []
    seen = False
    for t in rec.split():
        if _is_all(t):
            if not seen:
                out.append(f"{qualifier}all")
            seen = True
            continue
        out.append(t)
    return " ".join(out)


def _first_all(rec: str) -> Optional[str]:
    for t in rec.split()[1:]:
        if _is_all(t):
            low = t.lower()
            return low if low[0] in "+-~?" else "+all"
    return None


def spf_close(rec: str, open_term: Optional[str] = None) -> Optional[str]:
    """The record with what opens it to every server taken out: the named
    top level term dropped, and a +all, bare all or ?all set to ~all.
    None when the result would still be open, or would list no sender."""
    terms = rec.split()
    if open_term:
        terms = [t for t in terms if t.lower() != open_term.lower()]
    closed = " ".join(terms)
    closed = spf_replace_all(closed, "~") or closed
    if spf_is_open(closed) or closed == rec:
        return None
    # "v=spf1 ~all" lists no sender at all: that is a decision, not a fix.
    if not [t for t in closed.split()[1:] if not _is_all(t) and "=" not in t.split(":")[0]]:
        return None
    return closed


def spf_merge(records: List[str]) -> Optional[str]:
    """One record carrying every evaluated mechanism of ``records``, or None
    when the merge is a judgment call: a modifier (redirect=, exp=), or an
    input that is open to every server or has a syntax error.

    A pasted record must not authorize more than the published ones do. Each
    record is read up to its first all, since later terms are never tested
    (RFC 7208 section 5.1), and the merged all is the strictest published,
    never + or bare.
    """
    terms: List[str] = []
    alls: List[str] = []
    for rec in records:
        parts = rec.split()
        if not parts or parts[0].lower() != "v=spf1":
            return None
        if spf_is_open(rec) or spf_syntax.record_errors(rec):
            return None
        for t in parts[1:]:
            low = t.lower()
            if low.startswith(("redirect=", "exp=")):
                return None
            if _is_all(t):
                alls.append(low)
                break
            if low not in (x.lower() for x in terms):
                terms.append(t)
    all_term = "-all" if "-all" in alls else "~all"
    merged = " ".join(["v=spf1", *terms, all_term])
    # RFC 7208 section 4.6.4: past 10 lookups the record is a PermError, and
    # the services it includes add their own on top of the terms counted
    # here, so a merge already at the limit is not offered.
    if spf_lookup_terms(merged) > SPF_LOOKUP_LIMIT - 1:
        return None
    return merged


def spf_missing_record(domain: str, providers: List[str]) -> Dict:
    includes = [SPF_PROVIDER_INCLUDES[p] for p in providers if p in SPF_PROVIDER_INCLUDES]
    if includes:
        return record(
            "add", "TXT", domain, " ".join(["v=spf1", *includes, "~all"]),
            note=(f"Your MX records point at {', '.join(p for p in providers if p in SPF_PROVIDER_INCLUDES)}, "
                  "so this record covers mail sent from there. Add an include: for every other "
                  f"service that sends mail as {domain} before you publish it; each service's "
                  "setup page gives its include."))
    return record(
        "add", "TXT", domain,
        value_from=("Your email provider and each service that sends mail as you. Each one's "
                    "setup page gives an include:, and the record lists them all: "
                    "v=spf1 include:<first service> include:<second service> ~all"))


# ------------------------------------------------------------------
# MTA-STS
# ------------------------------------------------------------------

def mta_sts_id(now: Optional[datetime] = None, current: Optional[str] = None) -> str:
    """An id= for the _mta-sts record: the UTC date and a counter, different
    from the published id, since a changed id is what tells senders to fetch
    the policy again (RFC 8461 section 3.1). The date, not the time, so two
    audits on one day propose the same record."""
    day = (now or datetime.now(timezone.utc)).strftime("%Y%m%d")
    n = 1
    while f"{day}{n:02d}" == (current or ""):
        n += 1
    return f"{day}{n:02d}"


def mta_sts_policy(mode: str, mx_hosts: List[str], max_age: int) -> str:
    lines = ["version: STSv1", f"mode: {mode}"]
    lines += [f"mx: {h}" for h in mx_hosts]
    lines.append(f"max_age: {max_age}")
    return "\n".join(lines)


def mta_sts_new(domain: str, mx_hosts: List[str], now: Optional[datetime] = None) -> List[Dict]:
    """The three pieces of a new MTA-STS setup, in the order to publish them:
    the policy file, the name that serves it, then the TXT record that tells
    senders to fetch it."""
    url = f"https://mta-sts.{domain}/.well-known/mta-sts.txt"
    if mx_hosts:
        policy = record("file", "Policy file", url, mta_sts_policy("testing", mx_hosts, 604800),
                        note=("Testing mode: senders report failures but still deliver. Move to "
                              "mode: enforce once TLS-RPT reports show clean delivery. Serve it "
                              "as text/plain."))
    else:
        policy = record("file", "Policy file", url,
                        value_from=("Your MX hosts, one mx: line each, under version: STSv1, "
                                    "mode: testing and max_age: 604800. This audit did not read "
                                    "the MX records, so it cannot list them."))
    host = record("add", "A or CNAME", f"mta-sts.{domain}",
                  value_from=("Whoever hosts the policy file. The name must serve HTTPS with a "
                              f"valid certificate for mta-sts.{domain}."))
    txt = record("add", "TXT", f"_mta-sts.{domain}", f"v=STSv1; id={mta_sts_id(now)}",
                 note="Publish this last, once the policy file loads over HTTPS.")
    return [policy, host, txt]


def mta_sts_enforce(domain: str, card: Dict, mx_hosts: List[str],
                    now: Optional[datetime] = None) -> List[Dict]:
    url = f"https://mta-sts.{domain}/.well-known/mta-sts.txt"
    hosts = card.get("policy_mx") or mx_hosts
    max_age = card.get("policy_max_age") or 604800
    if hosts:
        policy = record("file", "Policy file", url, mta_sts_policy("enforce", hosts, max_age),
                        note=("Only the mode: line changes. Check every mx: line still matches "
                              "your MX records first: in enforce mode, senders refuse to deliver "
                              "to a host the policy does not list."))
    else:
        policy = record("file", "Policy file", url,
                        value_from="Your current policy file, with mode: testing changed to mode: enforce.")
    out = [policy]
    cur = card.get("record")
    new_id = mta_sts_id(now, dict(parse_tags(cur)).get("id"))
    new_txt = edit_tag_list(cur, {"id": new_id}) if cur else f"v=STSv1; id={new_id}"
    out.append(record("replace", "TXT", f"_mta-sts.{domain}", new_txt,
                      note="A new id= tells senders to fetch the changed policy.",
                      edit={"kind": "tags", "base": cur, "set": {"id": new_id}}
                      if cur else None))
    return out


# ------------------------------------------------------------------
# Enforcement and the order of the change set
# ------------------------------------------------------------------

_POLICY_RANK = {"none": 0, "quarantine": 1, "reject": 2}

# The protocols whose records say who may send as the domain. An enforcing
# DMARC policy comes after every one of them (see build_change_set).
SENDER_PROTOCOLS = ("SPF", "DKIM")

ENFORCE_HOLD = (
    "This step makes receivers act on mail that fails DMARC. Publish it only after the "
    "steps above, and only once your DMARC reports show every service that sends as you "
    "passing. This site never sees those reports, so it cannot tell you that."
)

# Record types the step check can read back with a fresh lookup.
CHECK_TYPES = ("TXT", "CNAME", "A or CNAME")


def policy_levels(rec: Optional[str]) -> tuple:
    """(p, sp, np) as ranks 0 to 2, each falling back the way RFC 9989
    section 4.7 has it: np to sp, sp to p."""
    tags = {}
    for k, v in parse_tags(rec):
        tags.setdefault(k, v.lower())
    p = _POLICY_RANK.get(tags.get("p", ""), 0)
    sp = _POLICY_RANK.get(tags["sp"], p) if "sp" in tags else p
    np_ = _POLICY_RANK.get(tags["np"], sp) if "np" in tags else sp
    return (p, sp, np_)


def makes_enforcing(current: Optional[str], new: Optional[str]) -> bool:
    """True when publishing ``new`` over ``current`` asks receivers to act on
    failing mail where the published record asks for less."""
    if not new:
        return False
    # Receivers differ: some honor pct and ignore t, some the reverse. A
    # change that stiffens any one population is enforcing.
    for honor_t, honor_pct in ((True, True), (True, False), (False, True)):
        before = (effective_levels(current, honor_t, honor_pct)
                  if current else (0, 0, 0))
        after = effective_levels(new, honor_t, honor_pct)
        if any(n > c and n > 0 for n, c in zip(after, before)):
            return True
    return False


def effective_levels(rec: Optional[str], honor_t: bool = True,
                     honor_pct: bool = True) -> tuple:
    """policy_levels as receivers apply them. t=y asks for one level less
    (RFC 9989 section 4.7). pct=0 does the same at RFC 7489 receivers, and a
    pct below 100 leaves part of the failing mail a level lower, counted here
    as half a level. So taking pct=5 or t=y out of a p=reject record is a
    rise in enforcement and waits behind the sender steps (#356)."""
    levels = policy_levels(rec)
    tags = {}
    for k, v in parse_tags(rec):
        tags.setdefault(k, v.lower())
    if any(t in tags and tags[t] not in _POLICY_RANK for t in ("p", "sp", "np")):
        # An invalid policy word: receivers treat the record as p=none at
        # best (RFC 9989 section 4.10.1), so fixing it turns the policy on.
        return (0, 0, 0)
    drop = 0.0
    if honor_t and tags.get("t") == "y":
        drop = 1.0
    try:
        pct = int(tags["pct"]) if tags.get("pct") else 100
    except ValueError:
        pct = 100
    if not honor_pct:
        pass
    elif pct <= 0:
        drop = max(drop, 1.0)
    elif pct < 100:
        drop = max(drop, 0.5)
    return tuple(max(lv - drop, 0) for lv in levels)


def pct_kept_note(pct: int) -> str:
    """The note under a proposed DMARC record that keeps the published pct."""
    return (f"This record keeps pct={pct} as published, so the policy still applies "
            f"to the same share of failing mail. If you have already removed pct, "
            f"leave it out here too.")


def pct_dropped_note(pct: int) -> str:
    """The note under a proposed DMARC record that leaves out a pct below 100."""
    return (f"This record drops pct={pct}. Receivers that still read pct (RFC 7489) "
            f"then apply the policy to all failing mail, not {pct}% of it.")


_PCT_KEPT_NOTE_RE = re.compile(
    re.escape(pct_kept_note(0)).replace("pct=0", r"pct=(\d+)"))


def _notes_match_value(entry: Dict) -> None:
    """Reword a "keeps pct" note on a step whose value has no pct. The note
    comes from one row and the value from every row folded into the step, so
    a row that removes pct left the note saying the opposite of the value."""
    if entry.get("protocol") != "DMARC" or not entry.get("value"):
        return
    if "pct" in dict(parse_tags(entry["value"])):
        return
    notes, dropped = [], None
    for note in entry["notes"]:
        m = _PCT_KEPT_NOTE_RE.search(note)
        if m:
            dropped = int(m.group(1))
            note = (note[:m.start()] + note[m.end():]).strip()
        if note and note not in notes:
            notes.append(note)
    if dropped is not None:
        notes.append(pct_dropped_note(dropped))
    entry["notes"] = notes


def is_under(host: str, domain: str) -> bool:
    """True when ``host`` is ``domain`` or a name under it."""
    h = (host or "").lower().rstrip(".")
    d = (domain or "").lower().rstrip(".")
    return bool(d) and (h == d or h.endswith("." + d))


def is_checkable(entry: Dict, domain: str) -> bool:
    """True when the step check can read this record back: a DNS record the
    audited domain publishes, with a value to compare (or a delete, or a name
    that only has to resolve). A policy file is a web page and a record in
    someone else's zone is not ours to look up, so both are confirmed by
    hand."""
    if entry.get("type") not in CHECK_TYPES or entry.get("op") not in ("add", "replace", "delete"):
        return False
    if not is_under(entry.get("host", ""), domain):
        return False
    if entry["op"] == "delete":
        return bool(entry.get("current"))
    if entry["type"] == "A or CNAME":
        return True
    return entry.get("value") is not None


# ------------------------------------------------------------------
# The change set
# ------------------------------------------------------------------

def build_change_set(items: List[Dict], editors: Dict[str, Callable],
                     domain: str = "") -> Dict:
    """Every record the plan asks for, in plan order, one entry per record.

    Rows that edit the same published record (DMARC rua, sp and np rows; a
    DKIM key in test mode with v= out of place) become one entry whose
    value carries every edit, so publishing the list in order never undoes
    an earlier step. Optional rows come after the rest, as in the plan.

    A step that makes the DMARC policy enforce (a stricter p=, sp= or np=) is
    marked ``enforcing`` and carries a ``hold`` that says why it waits. It
    never comes before an SPF or DKIM step: the records that cover the
    senders are published first, whatever order the plan listed the rows in.
    """
    ordered = ([i for i in items if not i.get("optional")]
               + [i for i in items if i.get("optional")])
    entries: List[Dict] = []
    by_key: Dict[tuple, Dict] = {}
    rows_without = 0
    for item in ordered:
        recs = item.get("records") or []
        if not recs:
            rows_without += 1
            continue
        for rec in recs:
            edit = rec.get("edit")
            key = None
            if edit and edit.get("base"):
                # An edit that enforces gets an entry of its own, after the
                # edits that do not: a report address goes out first and
                # stays at the published policy. proton.me (p=quarantine, no
                # rua) was given one step that added rua, raised p to reject
                # and added np=quarantine, so the reports that should decide
                # the move to reject could not exist before it.
                enf = bool(rec.get("enforcing")) or (
                    edit["kind"] == "dmarc" and makes_enforcing(edit["base"], rec.get("value")))
                key = (rec["type"], rec["host"].lower(), edit["kind"], edit["base"], enf)
            if key and key in by_key:
                entry = by_key[key]
                _merge_edit(entry["_edit"], edit)
                entry["value"] = _apply_edit(entry["_edit"], editors)
                entry["placeholder"] = has_placeholder(entry["value"])
                entry["enforcing"] = entry["enforcing"] or bool(rec.get("enforcing"))
                _add_reason(entry, item, rec)
                if not key[-1]:
                    # The enforcing step republishes the whole record, so it
                    # carries this edit too rather than undoing it.
                    later = by_key.get(key[:-1] + (True,))
                    if later:
                        _merge_edit(later["_edit"], edit, keep_own=True)
                        later["value"] = _apply_edit(later["_edit"], editors)
                        later["placeholder"] = has_placeholder(later["value"])
                continue
            entry = {
                "protocol": item.get("protocol", ""),
                "priority": item.get("priority", ""),
                "optional": bool(item.get("optional")),
                "actions": [],
                "why": [],
                "op": rec["op"],
                "type": rec["type"],
                "host": rec["host"],
                "value": rec.get("value"),
                "value_from": rec.get("value_from"),
                "current": rec.get("current"),
                "placeholder": bool(rec.get("placeholder")),
                "enforcing": bool(rec.get("enforcing")),
                "notes": [],
            }
            if rec.get("by"):
                entry["by"] = rec["by"]
            _add_reason(entry, item, rec)
            if key:
                entry["_edit"] = {"kind": edit["kind"], "base": edit["base"],
                                  "set": {}, "remove": [], "first": None}
                plain = by_key.get(key[:-1] + (False,)) if key[-1] else None
                if plain:
                    _merge_edit(entry["_edit"], plain["_edit"])
                _merge_edit(entry["_edit"], edit)
                clamps = (edit["kind"] == "dmarc"
                          and _no_weaker_subpolicy(entry["_edit"])["set"] != entry["_edit"]["set"])
                if plain or clamps:
                    entry["value"] = _apply_edit(entry["_edit"], editors)
                    entry["placeholder"] = has_placeholder(entry["value"])
                later = by_key.get(key[:-1] + (True,)) if not key[-1] else None
                if later:
                    _merge_edit(later["_edit"], edit, keep_own=True)
                    later["value"] = _apply_edit(later["_edit"], editors)
                    later["placeholder"] = has_placeholder(later["value"])
                by_key[key] = entry
            entries.append(entry)
    # Only a report address needs a step of its own: it is what the move to
    # enforcement waits on. Any other plain edit folds back into the
    # enforcing step, which already carries it, where the plain step stood.
    # A record's enforcing step comes after its plain one, whatever order the
    # plan listed the rows in.
    for key, entry in list(by_key.items()):
        if not key[-1]:
            continue
        plain = by_key.get(key[:-1] + (False,))
        if not plain:
            continue
        if "rua" not in plain["_edit"]["set"]:
            entries.remove(entry)
            entries[entries.index(plain)] = entry
            for field in ("actions", "why", "notes"):
                entry[field] = plain[field] + [x for x in entry[field] if x not in plain[field]]
            entry["priority"] = plain["priority"] if plain["priority"] else entry["priority"]
            entry["optional"] = plain["optional"] and entry["optional"]
            continue
        if entries.index(entry) < entries.index(plain):
            entries.remove(entry)
            entries.insert(entries.index(plain) + 1, entry)
    for e in entries:
        if e["protocol"] == "DMARC" and e["type"] == "TXT" and e["value"] is not None:
            base = (e.get("_edit") or {}).get("base")
            e["enforcing"] = e["enforcing"] or makes_enforcing(base, e["value"])
    # A step whose value is the owner's call (move to enforcement) comes after
    # the exact edits to the same record, so it starts from the edited one.
    for e in [e for e in entries if e["value"] is None and e["op"] == "replace"]:
        same = [n for n, o in enumerate(entries)
                if o is not e and o["value"] is not None
                and (o["type"], o["host"].lower()) == (e["type"], e["host"].lower())]
        if same and same[-1] > entries.index(e):
            entries.remove(e)
            entries.insert(same[-1], e)
    # MTA-STS testing mode is judged by TLS-RPT reports, so a new TLS-RPT
    # record goes ahead of the MTA-STS steps when the plan has both.
    _first_sts = next((n for n, e in enumerate(entries) if e["protocol"] == "MTA-STS"), None)
    if _first_sts is not None:
        _rpt = [e for e in entries[_first_sts:] if e["protocol"] == "TLS-RPT"]
        if _rpt:
            rest = [e for e in entries[_first_sts:] if e["protocol"] != "TLS-RPT"]
            entries = entries[:_first_sts] + _rpt + rest
    # An enforcing policy never comes before the steps that cover the senders.
    _last_sender = max((n for n, e in enumerate(entries) if e["protocol"] in SENDER_PROTOCOLS),
                       default=-1)
    if _last_sender >= 0:
        _head = entries[:_last_sender + 1]
        if any(e["enforcing"] for e in _head):
            entries = ([e for e in _head if not e["enforcing"]]
                       + [e for e in _head if e["enforcing"]] + entries[_last_sender + 1:])
    for n, e in enumerate(entries, 1):
        e["step"] = n
        e.pop("_edit", None)
        _notes_match_value(e)
        if e["enforcing"]:
            e["hold"] = ENFORCE_HOLD
        else:
            e.pop("enforcing")
        e["checkable"] = is_checkable(e, domain)
    for item in items:
        for rec in item.get("records") or []:
            rec.pop("edit", None)
    exact = sum(1 for e in entries if e["value"] is not None)
    return {"entries": entries, "exact": exact,
            "from_provider": len(entries) - exact,
            "placeholders": sum(1 for e in entries if e["placeholder"]),
            "rows_without_records": rows_without}


def _merge_edit(into: Dict, edit: Dict, keep_own: bool = False) -> None:
    """Fold one row's edit into a merged one. keep_own leaves the tags the
    merged edit already sets alone: an enforcing step keeps its own p= when
    an earlier step's edit is carried into it."""
    for k, v in (edit.get("set") or {}).items():
        if keep_own and k in into["set"]:
            continue
        into["set"][k] = v
        if k in into["remove"]:
            into["remove"].remove(k)
    for t in edit.get("remove") or ():
        if keep_own and t in into["set"]:
            continue
        if t not in into["remove"]:
            into["remove"].append(t)
        into["set"].pop(t, None)
    into["first"] = into.get("first") or edit.get("first")


def _no_weaker_subpolicy(edit: Dict) -> Dict:
    """A DMARC edit whose sp= or np= would ask for less than its p=, raised
    to p=. The plan offers np= at the published p (np=quarantine for a
    p=quarantine record); once the same step raises p, that np would be a
    weaker policy for made-up subdomains than the domain's own."""
    p = (edit["set"].get("p") or dict(parse_tags(edit.get("base"))).get("p") or "").lower()
    rank = _POLICY_RANK.get(p)
    if rank is None:
        return edit
    out = dict(edit, set=dict(edit["set"]))
    for tag in ("sp", "np"):
        v = (out["set"].get(tag) or "").lower()
        if v in _POLICY_RANK and _POLICY_RANK[v] < rank:
            out["set"][tag] = p
    return out


def _apply_edit(edit: Dict, editors: Dict[str, Callable]) -> Optional[str]:
    if edit["kind"] == "dmarc":
        edit = _no_weaker_subpolicy(edit)
    fn = editors[edit["kind"]]
    if edit["kind"] == "tags":
        return fn(edit["base"], edit["set"], edit["remove"], first=edit.get("first"))
    return fn(edit["base"], edit["set"], edit["remove"])


def _add_reason(entry: Dict, item: Dict, rec: Dict) -> None:
    if item.get("action") and item["action"] not in entry["actions"]:
        entry["actions"].append(item["action"])
    why = item.get("plain_head") or item.get("impact")
    if why and why not in entry["why"]:
        entry["why"].append(why)
    if rec.get("note") and rec["note"] not in entry["notes"]:
        entry["notes"].append(rec["note"])


def mx_hosts_from_card(card: Optional[Dict]) -> List[str]:
    """MX hostnames in preference order, from the MX card."""
    if not card or card.get("status") == "unavailable":
        return []
    hosts = card.get("mx_hosts")
    if hosts is not None:
        return list(hosts)
    out = []
    for line in (card.get("record") or "").splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1] not in (".", ""):
            out.append(parts[1].rstrip("."))
    return out


def dkim_selector_records(card: Dict) -> Dict[str, Dict]:
    """selector -> {"record", "cname_target"} from the DKIM card."""
    out = {}
    for s in card.get("dkim_selectors") or []:
        out[s["selector"]] = s
    if out:
        return out
    for line in (card.get("record") or "").splitlines():
        m = re.match(r"^([^\s:]+)\._domainkey:\s*(.*)$", line)
        if m:
            out[m.group(1)] = {"selector": m.group(1), "record": m.group(2), "cname_target": None}
    return out
