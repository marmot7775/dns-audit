"""Ranges that together cover every address open the domain like ip4:0.0.0.0/0.

ip4:0.0.0.0/1 ip4:128.0.0.0/1 authorizes every IPv4 sender, so any forger
passes SPF and, through SPF alignment, DMARC. Judged one term at a time they
were two "broad range" warnings on an amber card. RFC 7208 section 5.6.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import audit_engine
import result_transformer
from conftest import FakeZone, fake_dns

DOMAIN = "union.example.test"


def _card(spf, extra=None):
    zone = {DOMAIN: {"TXT": [spf]}}
    zone.update(extra or {})
    with fake_dns(FakeZone(zone)):
        raw = audit_engine._raw_check_spf(DOMAIN)
    return raw, result_transformer.transform_spf(raw, has_mx=True)


def test_two_halves_of_ipv4_fail_the_card():
    raw, card = _card("v=spf1 ip4:0.0.0.0/1 ip4:128.0.0.0/1 -all")
    assert card["status"] == "fail"
    assert raw["open_terms"], raw.get("wide_terms")


def test_halves_split_across_an_include_fail_the_card():
    raw, card = _card("v=spf1 ip4:0.0.0.0/1 include:_s.union.example.test -all",
                      {"_s.union.example.test": {"TXT": ["v=spf1 ip4:128.0.0.0/1 -all"]}})
    assert card["status"] == "fail"


def test_ipv6_halves_fail_the_card():
    _, card = _card("v=spf1 ip6:::/1 ip6:8000::/1 -all")
    assert card["status"] == "fail"


def test_ranges_short_of_the_whole_space_are_not_open():
    raw, card = _card("v=spf1 ip4:0.0.0.0/1 ip4:128.0.0.0/2 -all")
    assert not raw["open_terms"]
    assert card["status"] != "fail"


def test_a_failing_qualifier_does_not_count_toward_the_union():
    raw, _ = _card("v=spf1 ip4:0.0.0.0/1 -ip4:128.0.0.0/1 -all")
    assert not raw["open_terms"]
