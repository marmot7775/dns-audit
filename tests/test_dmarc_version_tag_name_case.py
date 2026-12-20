"""V=DMARC1 is a DMARC record: only the value DMARC1 is case sensitive.

RFC 9989 section 4.8: dmarc-version = "v" *WSP "=" *WSP %s"DMARC1". The
quoted "v" is case insensitive under RFC 5234 section 2.3, as every other
tag name is (P=REJECT already passed). The card said "No DMARC policy
published" and the plan added a second, weaker record, which would leave
receivers with two records and no DMARC at all.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import dns_tools
from test_verdict_names_broken_records import _zone

DOMAIN = "vcase.example.test"


def test_version_tag_name_is_case_insensitive():
    assert dns_tools.is_dmarc_version_tag("V=DMARC1; p=reject")
    assert dns_tools.is_dmarc_version_tag("V = DMARC1; p=reject")
    assert not dns_tools.is_dmarc_version_tag("V=dmarc1; p=reject")
    assert not dns_tools.is_dmarc_version_tag("v=DMARC10; p=reject")


def test_upper_case_v_record_is_graded_as_published(audit):
    record = f"V=DMARC1; p=reject; rua=mailto:d@{DOMAIN}"
    result = audit(_zone(record, "v=spf1 mx -all", domain=DOMAIN), DOMAIN, dkim_selector="s1")
    card = {c["name"]: c for c in result["checks"]}["DMARC"]
    assert card["status"] == "pass", (card["status"], card.get("verdict"))
    for item in result["security_roadmap"]["items"]:
        for rec in item.get("records") or []:
            assert rec.get("op") != "add" or not rec.get("host", "").startswith("_dmarc."), rec
