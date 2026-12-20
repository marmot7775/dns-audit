"""The spoofing tile is never green while direct domain spoofing is exposed.

"v=DMARC1; p=none; sp=reject" protects every vector but the one the headline
is about: mail that fakes the domain itself. The tile read green "Strong"
under a warn headline and a warn card.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from test_verdict_names_broken_records import _zone

DOMAIN = "direct.example.test"


def _tile(audit, record):
    result = audit(_zone(record, "v=spf1 mx -all", domain=DOMAIN), DOMAIN, dkim_selector="s1")
    return result["executive_summary"]["spoofing_protection"]


def test_p_none_with_sp_reject_is_not_green(audit):
    tile = _tile(audit, f"v=DMARC1; p=none; sp=reject; rua=mailto:d@{DOMAIN}")
    assert tile["color"] == "amber", tile
    assert tile["label"] != "Strong"


def test_reject_is_still_full(audit):
    tile = _tile(audit, f"v=DMARC1; p=reject; rua=mailto:d@{DOMAIN}")
    assert tile["color"] == "green", tile
