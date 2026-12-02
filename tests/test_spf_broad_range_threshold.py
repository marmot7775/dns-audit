"""One threshold for an overly broad ip4: or ip6: range.

posteo.de (2026-11-28) publishes ip6 ranges of /47 and /48, and both were
called very broad. The SPF card warned at /48 or shorter and the
misconfiguration list at shorter than /48, so the two disagreed as well. A
/48 is one site's assignment and a /47 is two; the line now sits at /32, a
whole provider allocation, the IPv6 counterpart of an IPv4 /16. Both places
read it from spf_recursive.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from spf_recursive import BROAD_IP6_PREFIX, is_broad_range  # noqa: E402
from test_verdict_names_broken_records import _zone  # noqa: E402

DOMAIN = "broad.test"
DMARC = "v=DMARC1; p=reject; rua=mailto:d@broad.test"


# The card body shows each engine issue by its plain_english line.
CARD_LINE = "This IPv6 range is very broad"


def _spf_card(audit, spf):
    result = audit(_zone(DMARC, spf, domain=DOMAIN), DOMAIN, dkim_selector="s1")
    return next(c for c in result["checks"] if c["name"] == "SPF"), result


def test_the_threshold():
    assert BROAD_IP6_PREFIX == 32
    assert not is_broad_range("ip6", 48)
    assert not is_broad_range("ip6", 47)
    assert not is_broad_range("ip6", 36)
    assert is_broad_range("ip6", 32)
    assert is_broad_range("ip6", 24)
    assert is_broad_range("ip4", 16)
    assert not is_broad_range("ip4", 17)
    assert not is_broad_range("ip4", 0) and not is_broad_range("ip6", 0)


def test_site_sized_ipv6_ranges_are_not_called_broad(audit):
    card, result = _spf_card(
        audit, "v=spf1 mx ip6:2001:db8::/47 ip6:2001:db8:2::/48 -all")
    assert CARD_LINE not in repr(card), card
    assert "Broad IPv6 range" not in repr(result)


def test_a_provider_sized_range_is_called_broad_in_both_places(audit):
    card, result = _spf_card(audit, "v=spf1 mx ip6:2001:db8::/32 -all")
    assert CARD_LINE in repr(card), card
    assert "Broad IPv6 range: 2001:db8::/32" in repr(result)
