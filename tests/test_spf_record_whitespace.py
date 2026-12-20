"""Only a plain space separates SPF terms, and the record starts with v=spf1.

RFC 7208 section 4.5: a record that does not begin with exactly "v=spf1"
followed by SP or the end of the record is discarded, so a leading space or a
tab after the version leaves the domain with no SPF record. The section 12
grammar allows only SP between terms, so a tab between terms is a syntax
error and check_host() returns permerror. pyspf matches ``^v=spf1$|^v=spf1 ``
on the raw string, which is what receivers do. The card graded all of these
green.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import audit_engine
import result_transformer
from conftest import FakeZone, fake_dns
from dns_tools import is_spf_record

DOMAIN = "ws.example.test"


def _card(spf, extra=None):
    zone = {DOMAIN: {"TXT": spf if isinstance(spf, list) else [spf]}}
    zone.update(extra or {})
    with fake_dns(FakeZone(zone)):
        raw = audit_engine._raw_check_spf(DOMAIN)
    return raw, result_transformer.transform_spf(raw, has_mx=True)


def test_version_match_reads_the_published_text():
    assert is_spf_record("v=spf1 ip4:192.0.2.1 -all")
    assert is_spf_record("v=spf1")
    assert is_spf_record("V=SPF1 -all")
    assert not is_spf_record(" v=spf1 ip4:192.0.2.1 -all")
    assert not is_spf_record("v=spf1\tip4:192.0.2.1 -all")
    assert not is_spf_record("v=spf10 -all")


def test_leading_space_is_not_an_spf_record():
    raw, card = _card(" v=spf1 ip4:192.0.2.1 -all")
    assert card["status"] == "fail"
    assert raw.get("record") is None
    assert any("space" in i["plain_english"] for i in raw["issues"])


def test_tab_after_the_version_is_not_an_spf_record():
    raw, card = _card("v=spf1\tip4:192.0.2.1 -all")
    assert card["status"] == "fail"
    assert raw.get("record") is None


def test_tab_between_terms_is_a_syntax_error():
    raw, card = _card("v=spf1 ip4:192.0.2.1\t-all")
    assert card["status"] == "fail"
    assert raw["syntax_errors"], raw
    assert any("tab" in e["issue"].lower() or "space" in e["issue"].lower()
               for e in raw["syntax_errors"])


def test_include_target_with_a_leading_space_is_a_permerror():
    _, card = _card("v=spf1 include:_spf.v.example -all",
                    {"_spf.v.example": {"TXT": [" v=spf1 ip4:192.0.2.1 -all"]}})
    assert card["status"] == "fail"


def test_a_discarded_record_beside_a_valid_one_is_not_a_second_record():
    raw, card = _card([" v=spf1 ip4:192.0.2.1 -all", "v=spf1 ip4:192.0.2.10 -all"])
    assert not raw.get("multiple_records")
    assert raw["record"] == "v=spf1 ip4:192.0.2.10 -all"
    assert card["status"] == "pass"
