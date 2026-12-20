"""fo=0:1 is malformed: RFC 9989 section 4.8 allows at most one of 0 and 1.

Section 4.7 describes them as alternatives, and the ABNF repeats none of the
values. A malformed optional value is amber (receivers ignore it), the same
as fo=2.
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from test_verdict_names_broken_records import _zone

DOMAIN = "fo.example.test"
BASE = f"v=DMARC1; p=reject; rua=mailto:d@{DOMAIN}; ruf=mailto:f@{DOMAIN}"


def _card(audit, fo):
    result = audit(_zone(f"{BASE}; fo={fo}", "v=spf1 mx -all", domain=DOMAIN),
                   DOMAIN, dkim_selector="s1")
    return {c["name"]: c for c in result["checks"]}["DMARC"]


@pytest.mark.parametrize("fo", ["0:1", "1:0", "d:d"])
def test_clashing_or_repeated_fo_values_are_amber(audit, fo):
    assert _card(audit, fo)["status"] == "warn"


@pytest.mark.parametrize("fo", ["1", "0:d:s", "d:s"])
def test_valid_fo_values_still_pass(audit, fo):
    assert _card(audit, fo)["status"] == "pass"
