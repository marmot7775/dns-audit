"""SPF plan records agree with the card's suggestion and keep detected senders.

Three plan rows offered a record that disagreed with the text beside it: a
?all after the effective all got a replace row with no value, a ?all record
was told to add the Google include and change the ending but was given a
record with neither change done together, and the critical "Remove +all"
record dropped a sender the same audit had detected (RFC 7208 section 5.1,
section 4.6.2).
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from conftest import FakeZone
from test_verdict_names_broken_records import _DKIM_P

D = "senders.example.test"
GOOGLE = "include:_spf.google.com"


def _zone(spf, google=True):
    records = {
        D: {"TXT": [spf], "A": ["203.0.113.10"], "NS": [f"ns1.{D}", f"ns2.{D}"],
            "MX": [(1, "aspmx.l.google.com")] if google else [(10, f"mx1.{D}")]},
        f"_dmarc.{D}": {"TXT": [f"v=DMARC1; p=reject; rua=mailto:d@{D}"]},
        f"mx1.{D}": {"A": ["203.0.113.11"]},
        f"ns1.{D}": {"A": ["203.0.113.53"]},
        f"ns2.{D}": {"A": ["198.51.100.53"]},
        "aspmx.l.google.com": {"A": ["142.250.1.27"]},
        "_spf.google.com": {"TXT": ["v=spf1 ip4:142.250.0.0/15 ~all"]},
    }
    if google:
        records[f"google._domainkey.{D}"] = {"TXT": ["v=DKIM1; k=rsa; p=" + _DKIM_P]}
    else:
        records[f"s1._domainkey.{D}"] = {"TXT": ["v=DKIM1; k=rsa; p=" + _DKIM_P]}
    return FakeZone(records)


def _spf_entries(result):
    out = []
    for item in result["security_roadmap"]["items"]:
        if item.get("protocol") != "SPF":
            continue
        for rec in item.get("records") or []:
            out.append((item, rec))
    return out


def test_question_all_after_the_effective_all_has_no_empty_row(audit):
    result = audit(_zone("v=spf1 ip4:192.0.2.1 -all ?all", google=False), D,
                   dkim_selector="s1")
    for item, rec in _spf_entries(result):
        assert rec.get("value") or rec.get("value_from"), (item["action"], rec)
        assert "?all tells receivers nothing" not in (rec.get("note") or ""), rec


def test_question_all_suggestion_adds_the_sender_and_fixes_the_ending(audit):
    result = audit(_zone("v=spf1 ip4:192.0.2.1 ?all"), D)
    card = {c["name"]: c for c in result["checks"]}["SPF"]
    want = f"v=spf1 ip4:192.0.2.1 {GOOGLE} ~all"
    assert want in (card.get("fix") or ""), card.get("fix")
    assert f"{GOOGLE} ?all" not in (card.get("fix") or "")
    values = [rec.get("value") for _, rec in _spf_entries(result) if rec.get("value")]
    assert values == [want], values


def test_missing_all_suggestion_adds_an_ending(audit):
    result = audit(_zone("v=spf1 ip4:192.0.2.1"), D)
    card = {c["name"]: c for c in result["checks"]}["SPF"]
    fix = card.get("fix") or ""
    assert f"v=spf1 ip4:192.0.2.1 {GOOGLE} ~all" in fix, fix


def test_closing_plus_all_keeps_the_detected_sender(audit):
    result = audit(_zone("v=spf1 ip4:192.0.2.1 +all"), D)
    entries = [(i, r) for i, r in _spf_entries(result) if r.get("value")]
    assert entries, _spf_entries(result)
    item, rec = entries[0]
    assert rec["value"] == f"v=spf1 ip4:192.0.2.1 {GOOGLE} ~all", rec
    assert "Google Workspace" in (rec.get("note") or ""), rec
