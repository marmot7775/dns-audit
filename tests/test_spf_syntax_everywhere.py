"""SPF records a receiver cannot parse, graded Pass (#339, #340, #343, #345).

RFC 7208 section 4.6: a syntax error anywhere in a record is a permerror.
Sections 5.2 and 6.1 pass a permerror in an include or redirect target up to
the record that points at it.

- Terms that start with a known mechanism name were accepted whatever
  followed (a/33, all:foo, a dotted netmask, a macro letter that is not one).
- Two terms joined with no space were repaired, graded Pass, and the repaired
  text was shown as the record.
- A record reached through include or redirect was never syntax checked, and
  a redirect target ending ?all or with no all passed.
- An MX host whose address query failed was dropped from the walk, and a
  failed a: lookup was blamed on the audited domain.
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import spf_syntax
from conftest import FakeZone

D = "syntax.test"
TARGET = f"_spf.{D}"


def _zone(spf, extra=None):
    records = {
        D: {"NS": [f"ns1.{D}", f"ns2.{D}"], "A": ["192.0.2.9"], "TXT": [spf],
            "MX": [(10, f"mail.{D}")]},
        f"mail.{D}": {"A": ["203.0.113.11"]},
        f"ns1.{D}": {"A": ["203.0.113.21"]},
        f"ns2.{D}": {"A": ["203.0.113.22"]},
        f"_dmarc.{D}": {"TXT": [f"v=DMARC1; p=reject; rua=mailto:d@{D}"]},
        "a.test": {"TXT": ["v=spf1 ip4:198.51.100.1 -all"]},
    }
    records.update(extra or {})
    return FakeZone(records)


def _spf(result):
    return next(c for c in result["checks"] if c["name"] == "SPF")


def _texts(card, kind):
    return [d["text"] for d in card["details"] if d["type"] == kind]


# ---------------------------------------------------------------
# The grammar
# ---------------------------------------------------------------

BROKEN_TERMS = [
    "a/33", "mx//129", "a:mail.t.test/99", "a/999//999",
    "ip4:192.0.2.0/255.255.255.0", "ip4:192.0.2.0/024", "ip6:fe80::1%eth0",
    "all:foo", "ptr:", "exists:%{z}.t.test", "include:%{d", "a:%x.t.test",
    "ip4:1.2.3", "ip4:01.2.3.4", "include:", "redirect=", "+redirect=x.test",
    "inclde:x.test", "ip4", "a/", "mx:/24", "ip4:192.0.2.0/33", "ip6:2001:db8::/129",
]

VALID_TERMS = [
    "a", "mx", "a/24", "mx//64", "a/24//64", "a:mail.t.test/24", "mx:t.test//64",
    "-all", "~all", "?all", "+all", "all", "include:_spf.google.com",
    "exists:%{i}.%{d2r}.x.test", "exists:%{l=}.x.test", "exists:%{ir}.%{v}._spf.%{d2}",
    "ptr", "ptr:x.test", "ip4:192.0.2.0/24", "ip4:0.0.0.0/0", "ip4:192.0.2.1/32",
    "ip6:2001:db8::/32", "ip6:::1", "ip6:2001:db8::1/128", "ip6:::ffff:192.0.2.1",
    "redirect=_spf.x.test", "exp=explain.%{d}", "foo=bar", "ra=x", "v=spf1",
    "A:Mail.X.Test", "INCLUDE:x.test", "include:%{d}._spf.x.test", "a:%%x.test",
    "exists:%{L}.%{O}.x.test", "foo.bar=baz%{d}", "include:%{d1r+-}.x.test",
]


@pytest.mark.parametrize("term", BROKEN_TERMS)
def test_a_broken_term_is_named(term):
    assert spf_syntax.term_error(term), term


@pytest.mark.parametrize("term", VALID_TERMS)
def test_a_valid_term_is_left_alone(term):
    assert spf_syntax.term_error(term) is None, spf_syntax.term_error(term)


# ---------------------------------------------------------------
# #343: the card fails and names the term
# ---------------------------------------------------------------

@pytest.mark.parametrize("record,term", [
    ("v=spf1 a/33 -all", "a/33"),
    ("v=spf1 mx//129 -all", "mx//129"),
    ("v=spf1 a:mail.t.test/99 -all", "a:mail.t.test/99"),
    ("v=spf1 ip4:192.0.2.0/255.255.255.0 -all", "ip4:192.0.2.0/255.255.255.0"),
    ("v=spf1 ip4:192.0.2.0/024 -all", "ip4:192.0.2.0/024"),
    ("v=spf1 ip6:fe80::1%eth0 -all", "ip6:fe80::1%eth0"),
    ("v=spf1 ip4:192.0.2.1 all:foo -all", "all:foo"),
    ("v=spf1 ip4:192.0.2.1 ptr: -all", "ptr:"),
    ("v=spf1 exists:%{z}.t.test -all", "exists:%{z}.t.test"),
    ("v=spf1 include:%{d -all", "include:%{d"),
    ("v=spf1 a:%x.t.test -all", "a:%x.t.test"),
])
def test_a_term_receivers_cannot_parse_fails_the_card(audit, record, term):
    result = audit(_zone(record), D)
    card = _spf(result)
    assert card["status"] == "fail", (record, card["status"])
    assert any(f"'{term}' is not valid SPF" in t for t in _texts(card, "error")), card["details"]
    assert card["fix"] == f"Correct or remove '{term}'."
    assert result["executive_summary"]["headline"] != "Your domain is protected against spoofing."


def test_an_error_the_engine_already_words_is_not_reported_twice(audit):
    card = _spf(audit(_zone("v=spf1 inclde:a.test ip4:999.1.1.1 -all"), D))
    errors = _texts(card, "error")
    assert len(errors) == 2, errors
    assert not any("is not valid SPF" in t for t in errors)


def test_valid_records_still_pass(audit):
    for record in ("v=spf1 mx a/24 a:mail.syntax.test//64 include:a.test ~all",
                   "v=spf1 ip4:192.0.2.0/24 ip6:2001:db8::/32 exists:%{ir}.x.a.test -all",
                   "v=spf1 mx unknown-mod=whatever -all"):
        card = _spf(audit(_zone(record, {"x.a.test": {"A": ["127.0.0.2"]}}), D))
        assert card["status"] == "pass", (record, card["details"])


# ---------------------------------------------------------------
# #339: terms joined with no space
# ---------------------------------------------------------------

def test_joined_terms_fail_and_the_published_record_is_shown(audit):
    published = "v=spf1 ip4:192.0.2.0/24include:a.test ~all"
    result = audit(_zone(published), D)
    card = _spf(result)
    assert card["status"] == "fail"
    assert card["record"] == published
    assert any("run together without a space" in t for t in _texts(card, "error"))
    assert card["fix"] == ("Publish the record with a space between every term: "
                           "v=spf1 ip4:192.0.2.0/24 include:a.test ~all")
    assert result["executive_summary"]["headline"] != "Your domain is protected against spoofing."


# ---------------------------------------------------------------
# #340: the record an include or redirect reaches
# ---------------------------------------------------------------

BROKEN_TARGET = {TARGET: {"TXT": ["v=spf1 ip4:999.1.1.1 inclde:_spf.google.com -all"]}}


@pytest.mark.parametrize("record", [f"v=spf1 redirect={TARGET}", f"v=spf1 include:{TARGET} -all"])
def test_a_syntax_error_in_the_target_fails_the_card(audit, record):
    card = _spf(audit(_zone(record, BROKEN_TARGET), D))
    assert card["status"] == "fail"
    errors = " ".join(_texts(card, "error"))
    assert f"Your SPF chain reaches {TARGET}" in errors
    assert "'ip4:999.1.1.1'" in errors and "'inclde:_spf.google.com'" in errors
    assert card["fix"].startswith(f"Correct 'ip4:999.1.1.1' in the SPF record at {TARGET}")


def test_joined_terms_in_the_target_fail_the_card(audit):
    target = {TARGET: {"TXT": ["v=spf1 ip4:192.0.2.0/24include:a.test ~all"]}}
    card = _spf(audit(_zone(f"v=spf1 include:{TARGET} -all", target), D))
    assert card["status"] == "fail"
    assert any("joined with no space" in t for t in _texts(card, "error"))


@pytest.mark.parametrize("target_record,expected", [
    ("v=spf1 ip4:192.0.2.1 ?all", f"Change ?all to ~all or -all in the record at {TARGET}."),
    ("v=spf1 ip4:192.0.2.1", f"Add ~all or -all to the end of the SPF record at {TARGET}."),
])
def test_a_redirect_takes_its_ending_from_the_target(audit, target_record, expected):
    redirected = _spf(audit(_zone(f"v=spf1 redirect={TARGET}",
                                  {TARGET: {"TXT": [target_record]}}), D))
    direct = _spf(audit(_zone(target_record), D))
    assert redirected["status"] == direct["status"] == "warn"
    assert redirected["fix"] == expected


def test_a_redirect_to_a_sound_record_still_passes(audit):
    for target_record in ("v=spf1 ip4:192.0.2.1 -all", "v=spf1 ip4:192.0.2.1 ~all"):
        card = _spf(audit(_zone(f"v=spf1 redirect={TARGET}",
                                {TARGET: {"TXT": [target_record]}}), D))
        assert card["status"] == "pass", card["details"]


def test_a_redirect_chain_is_followed_to_its_end(audit):
    extra = {TARGET: {"TXT": [f"v=spf1 redirect=two.{D}"]},
             f"two.{D}": {"TXT": ["v=spf1 ip4:192.0.2.1 ?all"]}}
    card = _spf(audit(_zone(f"v=spf1 redirect={TARGET}", extra), D))
    assert card["status"] == "warn"
    assert f"two.{D}" in card["fix"]


# ---------------------------------------------------------------
# #345: lookups that did not complete
# ---------------------------------------------------------------

def test_a_failed_mx_host_address_is_not_a_clean_pass(audit):
    zone = _zone("v=spf1 mx -all")
    zone.fail(f"mail.{D}", "A")
    zone.fail(f"mail.{D}", "AAAA")
    card = _spf(audit(zone, D))
    assert card["status"] == "warn"
    assert not any("well within the 10-lookup limit" in t for t in _texts(card, "good"))
    warning = " ".join(_texts(card, "warning"))
    assert f"The term mx in {D}'s SPF record needs the address of mail.{D}" in warning


def test_a_failed_a_lookup_names_the_term_and_the_host(audit):
    zone = _zone("v=spf1 a:relay.other.test -all")
    zone.fail("relay.other.test", "A")
    zone.fail("relay.other.test", "AAAA")
    card = _spf(audit(zone, D))
    assert card["status"] == "warn"
    warning = " ".join(_texts(card, "warning"))
    assert "The term a:relay.other.test" in warning
    assert "needs the address of relay.other.test" in warning
    assert f"The DNS query for {D} failed" not in warning
    assert "include" not in card["fix"]
    assert "relay.other.test" in card["fix"]


def test_a_failed_include_lookup_keeps_its_own_message(audit):
    zone = _zone("v=spf1 include:gone.other.test -all")
    zone.fail("gone.other.test", "TXT")
    card = _spf(audit(zone, D))
    assert card["status"] == "warn"
    assert any("The DNS query for gone.other.test failed to answer" in t
               for t in _texts(card, "warning"))
