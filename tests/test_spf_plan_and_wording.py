"""SPF surfaces that disagreed with the SPF card (#337, #338, #341, #342,
#344, #346, #347, #348).

The card was taught what authorizes every server, what a syntax error is and
which terms are never evaluated. The plan's records, the card's suggested
record, the resilience block, the provider badge and the command line each
kept an older, simpler reading.
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import plan_records
import spf_recursive
from conftest import FakeZone
from test_dmarc_grades import _DKIM_P

D = "plan.test"


def _zone(spf, extra=None, google=False):
    records = {
        D: {"NS": [f"ns1.{D}", f"ns2.{D}"], "A": ["192.0.2.9"],
            "MX": [(10, f"mail.{D}")]},
        f"mail.{D}": {"A": ["203.0.113.11"]},
        f"ns1.{D}": {"A": ["203.0.113.21"]},
        f"ns2.{D}": {"A": ["203.0.113.22"]},
        f"_dmarc.{D}": {"TXT": [f"v=DMARC1; p=reject; rua=mailto:d@{D}"]},
    }
    if spf:
        records[D]["TXT"] = spf if isinstance(spf, list) else [spf]
    if google:
        # Google's MX and its DKIM selector: a service that sends as the domain.
        records[D]["MX"] = [(1, "aspmx.l.google.com"), (5, "alt1.aspmx.l.google.com")]
        records[f"google._domainkey.{D}"] = {"TXT": ["v=DKIM1; k=rsa; p=" + _DKIM_P]}
        records["_spf.google.com"] = {"TXT": ["v=spf1 ip4:198.51.100.0/24 ~all"]}
    records.update(extra or {})
    return FakeZone(records)


def _spf(result):
    return next(c for c in result["checks"] if c["name"] == "SPF")


def _rows(result):
    return [i for i in result["security_roadmap"]["items"] if i.get("protocol") == "SPF"]


def _values(result):
    return [r.get("value") for row in _rows(result) for r in row.get("records") or []]


# ---------------------------------------------------------------
# #344: the +all row follows the all that is evaluated
# ---------------------------------------------------------------

@pytest.mark.parametrize("record", [
    "v=spf1 ip4:192.0.2.1 -all +all",
    "v=spf1 ip4:192.0.2.1 exp=why+all.plan.test -all",
])
def test_a_plus_all_that_does_nothing_gets_no_critical_row(audit, record):
    result = audit(_zone(record), D)
    assert _spf(result)["status"] != "fail"
    assert not [r for r in _rows(result) if r["priority"] == "critical"], _rows(result)
    assert not any("any server on the internet" in (r.get("plain_head") or "")
                   for r in _rows(result))


@pytest.mark.parametrize("record", ["v=spf1 ip4:192.0.2.1 all", "v=spf1 ip4:192.0.2.1 +ALL"])
def test_a_bare_or_uppercase_all_gets_the_critical_row_and_a_record(audit, record):
    result = audit(_zone(record), D)
    assert _spf(result)["status"] == "fail"
    row = next(r for r in _rows(result) if r["priority"] == "critical")
    assert row["action"] == "Remove +all from your SPF record"
    assert _values(result) == ["v=spf1 ip4:192.0.2.1 ~all"]


def test_a_union_opening_gets_no_exact_closing_record(audit):
    # Two halves of IPv4 open the record together; spf_close compares single
    # tokens, so any record it offered would still authorize every sender.
    result = audit(_zone("v=spf1 ip4:0.0.0.0/1 ip4:128.0.0.0/1 ?all"), D)
    assert _spf(result)["status"] == "fail"
    assert not [v for v in _values(result) if v and v.startswith("v=spf1")], _values(result)


@pytest.mark.parametrize("record,expected", [
    ("v=spf1 ip4:192.0.2.1 ?all +all", "v=spf1 ip4:192.0.2.1 ~all"),
    ("v=spf1 ip4:192.0.2.1 +all -all", "v=spf1 ip4:192.0.2.1 ~all"),
    ("v=spf1 ip4:192.0.2.1 all", "v=spf1 ip4:192.0.2.1 ~all"),
    ("v=spf1 ip4:192.0.2.1 -all +all", None),
    ("v=spf1 ip4:192.0.2.1 ~all", None),
    ("v=spf1 ip4:192.0.2.1 exp=why+all.plan.test -all", None),
    ("v=spf1 ip4:192.0.2.1", None),
])
def test_replace_all_rewrites_only_the_effective_all(record, expected):
    assert plan_records.spf_replace_all(record) == expected


# ---------------------------------------------------------------
# #338: the offered record is not open
# ---------------------------------------------------------------

@pytest.mark.parametrize("record,expected", [
    ("v=spf1 ip4:192.0.2.1 ip4:0.0.0.0/0 ?all", "v=spf1 ip4:192.0.2.1 ~all"),
    ("v=spf1 mx ip4:0.0.0.0/0 +all", "v=spf1 mx ~all"),
])
def test_the_record_under_remove_x_does_not_contain_x(audit, record, expected):
    result = audit(_zone(record), D)
    assert _spf(result)["status"] == "fail"
    assert _values(result) == [expected]
    assert not plan_records.spf_is_open(expected)


@pytest.mark.parametrize("record,extra", [
    ("v=spf1 ip4:0.0.0.0/0 ?all", None),
    ("v=spf1 +all", None),
    ("v=spf1 include:open.test -all", {"open.test": {"TXT": ["v=spf1 +all"]}}),
])
def test_no_exact_record_when_closing_it_is_a_choice(audit, record, extra):
    result = audit(_zone(record, extra), D)
    assert _spf(result)["status"] == "fail"
    row = next(r for r in _rows(result) if r["priority"] == "critical")
    recs = row.get("records") or []
    assert recs and all(r.get("value") is None for r in recs), recs
    assert "no exact record can be offered" in recs[0]["value_from"]


# ---------------------------------------------------------------
# #337: a merged record authorizes no more than the published ones
# ---------------------------------------------------------------

@pytest.mark.parametrize("records,expected", [
    (["v=spf1 +all", "v=spf1 ip4:192.0.2.1 -all"], None),
    (["v=spf1 ip4:192.0.2.1 all", "v=spf1 ip4:192.0.2.2 -all"], None),
    (["v=spf1 ip4:0.0.0.0/0 -all", "v=spf1 ip4:192.0.2.2 -all"], None),
    (["v=spf1 ip4:192.0.2.1 inclde:x.test -all", "v=spf1 ip4:192.0.2.2 -all"], None),
    (["v=spf1 ip4:192.0.2.1 -all ip4:0.0.0.0/0", "v=spf1 ip4:192.0.2.2 -all"],
     "v=spf1 ip4:192.0.2.1 ip4:192.0.2.2 -all"),
    (["v=spf1 ip4:192.0.2.1 -all include:old-vendor.test", "v=spf1 ip4:192.0.2.2 ~all"],
     "v=spf1 ip4:192.0.2.1 ip4:192.0.2.2 -all"),
    (["v=spf1 ip4:192.0.2.1 ?all", "v=spf1 mx ~all"], "v=spf1 ip4:192.0.2.1 mx ~all"),
    (["v=spf1 ip4:192.0.2.1", "v=spf1 mx"], "v=spf1 ip4:192.0.2.1 mx ~all"),
])
def test_merge(records, expected):
    assert plan_records.spf_merge(records) == expected


def test_the_merge_row_never_offers_an_open_record(audit):
    result = audit(_zone(["v=spf1 +all", "v=spf1 ip4:192.0.2.1 -all"]), D)
    row = next(r for r in _rows(result) if "Merge the duplicate" in r["action"])
    assert all(r.get("value") is None for r in row["records"])
    result = audit(_zone(["v=spf1 ip4:192.0.2.1 -all ip4:0.0.0.0/0",
                          "v=spf1 ip4:192.0.2.2 -all"]), D)
    assert _values(result) == ["v=spf1 ip4:192.0.2.1 ip4:192.0.2.2 -all"]


# ---------------------------------------------------------------
# #341: the card's suggested record
# ---------------------------------------------------------------

@pytest.mark.parametrize("spf", [
    ["v=spf1 ip4:192.0.2.1 -all", "v=spf1 ip4:192.0.2.2 mx -all"],
    "v=spf1ip4:192.0.2.1 -all",
    "v=spf1 ip4:192.0.2.1 +all",
    "v=spf1 ip4:999.2.1 inclde:foo -all",
    "v=spf1 ip4:192.0.2.1 ip4:0.0.0.0/0 -all",
])
def test_no_suggestion_is_built_on_a_broken_or_open_record(audit, spf):
    card = _spf(audit(_zone(spf, google=True), D))
    assert card["status"] == "fail"
    assert "Suggested SPF record" not in (card.get("fix") or "")


def test_a_neutral_include_is_not_shadowed_by_a_second_copy(audit):
    card = _spf(audit(_zone("v=spf1 ?include:_spf.google.com -all", google=True), D))
    fix = card.get("fix") or ""
    assert "Suggested SPF record" not in fix
    assert "The record lists ?include:_spf.google.com" in fix
    assert "Remove the ? in front of it." in fix


def test_a_sound_record_still_gets_its_suggestion(audit):
    card = _spf(audit(_zone("v=spf1 ip4:192.0.2.1 -all", google=True), D))
    fix = card.get("fix") or ""
    assert "Suggested SPF record" in fix
    assert "v=spf1 ip4:192.0.2.1 include:_spf.google.com -all" in fix


# ---------------------------------------------------------------
# #342: resilience agrees with the card
# ---------------------------------------------------------------

@pytest.mark.parametrize("record,extra", [
    ("v=spf1 ip4:192.0.2.1 foo:bar -all", None),
    ("v=spf1 include:nospf.test -all", {"nospf.test": {"A": ["192.0.2.7"]}}),
    (f"v=spf1 include:{D} -all", None),
    ("v=spf1 a:n1.test a:n2.test mx:n3.test -all", None),
    ("v=spf1 ip4:192.0.2.0/24include:a.test ~all",
     {"a.test": {"TXT": ["v=spf1 ip4:198.51.100.1 -all"]}}),
    ("v=spf1 include:bad.test -all", {"bad.test": {"TXT": ["v=spf1 a/33 -all"]}}),
])
def test_resilience_does_not_call_a_permerror_valid(audit, record, extra):
    result = audit(_zone(record, extra), D)
    assert _spf(result)["status"] == "fail"
    res = result["resilience"]
    text = str(res)
    assert "SPF record is valid" not in text
    assert "SPF is functional" not in text
    assert res["mechanisms"]["spf"]["status"] == "broken"


def test_resilience_says_at_least_when_a_lookup_failed(audit):
    zone = _zone("v=spf1 include:a.test -all")
    zone.fail("a.test", "TXT")
    result = audit(zone, D)
    assert _spf(result)["status"] == "warn"
    note = result["resilience"]["mechanisms"]["spf"]["note"]
    assert "SPF record is valid" not in note
    assert "At least 1 of the 10 lookups" in note


def test_resilience_still_calls_a_sound_record_valid(audit):
    result = audit(_zone("v=spf1 mx -all"), D)
    assert "SPF record is valid (1/10 lookups used)." in result["resilience"]["mechanisms"]["spf"]["note"]


# ---------------------------------------------------------------
# #347: provider badges on label boundaries
# ---------------------------------------------------------------

def test_a_lookalike_include_gets_no_vendor_badge(audit):
    extra = {"sendgrid.net.attacker.test": {"TXT": ["v=spf1 ip4:192.0.2.1 -all"]},
             "notzoho.com.evil.test": {"TXT": ["v=spf1 ip4:192.0.2.2 -all"]},
             "u123.sendgrid.net": {"TXT": ["v=spf1 ip4:192.0.2.3 -all"]}}
    card = _spf(audit(_zone("v=spf1 include:sendgrid.net.attacker.test "
                            "include:notzoho.com.evil.test include:u123.sendgrid.net -all",
                            extra), D))
    providers = {m["value"]: m.get("provider")
                 for m in card["spf_deep"]["mechanisms"] if m.get("type") == "include"}
    assert providers["sendgrid.net.attacker.test"] == "Unknown service"
    assert providers["notzoho.com.evil.test"] == "Unknown service"
    assert providers["u123.sendgrid.net"] == "SendGrid"


# ---------------------------------------------------------------
# #348: wording
# ---------------------------------------------------------------

def test_an_empty_include_is_reported_once_by_its_term(audit):
    result = audit(_zone("v=spf1 include: -all"), D)
    card = _spf(result)
    assert card["status"] == "fail"
    text = " ".join(d["text"] for d in card["details"]) + (card.get("fix") or "")
    assert "include for ." not in text
    assert "Your SPF chain includes ," not in text
    assert not any("include for ." in (r.get("action") or "") for r in _rows(result))
    assert len([d for d in card["details"] if d["type"] == "error"]) == 1


def test_a_broken_redirect_is_called_a_redirect(audit):
    result = audit(_zone("v=spf1 redirect=nospf.test", {"nospf.test": {"A": ["192.0.2.7"]}}), D)
    card = _spf(result)
    assert card["status"] == "fail"
    errors = " ".join(d["text"] for d in card["details"] if d["type"] == "error")
    assert "hands evaluation to nospf.test with redirect=" in errors
    assert "RFC 7208 section 6.1" in errors
    assert "includes nospf.test" not in errors
    assert "Remove the include" not in (card.get("fix") or "")
    assert not any("Remove the include" in (r.get("action") or "") for r in _rows(result))


def test_a_broken_include_keeps_its_wording(audit):
    card = _spf(audit(_zone("v=spf1 include:nospf.test -all",
                            {"nospf.test": {"A": ["192.0.2.7"]}}), D))
    assert any("Your SPF chain includes nospf.test" in d["text"] for d in card["details"])


# ---------------------------------------------------------------
# #346: the command line verdict
# ---------------------------------------------------------------

@pytest.mark.parametrize("spf,extra,expected", [
    (None, None, "NO SPF RECORD"),
    (["v=spf1 ip4:192.0.2.1 -all", "v=spf1 ip4:192.0.2.2 -all"], None,
     "FAIL (more than one SPF record)"),
    ("v=spf1 include:nospf.test -all", {"nospf.test": {"A": ["192.0.2.7"]}}, "FAIL"),
    ("v=spf1 a:n1.test a:n2.test exists:n3.test -all", None, "FAIL (more than 2 void lookups)"),
    ("v=spf1 foo:bar -all", None, "FAIL (syntax error)"),
    ("v=spf1 ip4:192.0.2.1 +all", None, "FAIL (authorizes every server)"),
    ("v=spf1 mx -all", None, "PASS"),
    # The card's verdicts for these, which the command line called PASS.
    ("v=spf1 ip4:192.0.2.1include:_spf.x.test -all",
     {"_spf.x.test": {"TXT": ["v=spf1 ip4:192.0.2.2 -all"]}},
     "FAIL (two terms are joined with no space between them)"),
    ("v=spf1 ip4:0.0.0.0/1 ip4:128.0.0.0/1 -all", None, "FAIL (authorizes every server)"),
    ("v=spf1 ip4:192.0.2.1 -all ip4:192.0.2.2", None, "WARN (terms after all are never evaluated)"),
    ("v=spf1 ip4:192.0.2.1 ?all", None, "WARN (?all tells receivers nothing)"),
    ("v=spf1 ip4:192.0.2.1", None, "WARN (no all mechanism, so unlisted servers get neutral)"),
])
def test_the_cli_verdict_agrees_with_the_card(audit_zone, spf, extra, expected):
    result = audit_zone(_zone(spf, extra), lambda: spf_recursive.count_spf_lookups(D))
    assert spf_recursive.cli_verdict(result) == expected


def test_the_cli_shows_the_published_record_not_the_repaired_one(audit_zone):
    spf = "v=spf1 ip4:192.0.2.1include:_spf.x.test -all"
    result = audit_zone(_zone(spf, {"_spf.x.test": {"TXT": ["v=spf1 ip4:192.0.2.2 -all"]}}),
                        lambda: spf_recursive.count_spf_lookups(D))
    assert result["published_record"] == spf
