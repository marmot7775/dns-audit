"""A DKIM key the card fails as unusable is not working DKIM anywhere else.

When the only key is one no signature can verify against (it does not
decode, it accepts SHA-1 only, its s= excludes email: RFC 6376 section
3.6.1, RFC 8301), the DKIM card was red while resilience said "high,
strongest configuration", the DMARC evaluation said "redundant paths" and
the summary said "SPF, DKIM, and DMARC are all in place". The domain is SPF
only. One predicate, dkim_formatter.dkim_key_usable, now answers for all of
them.
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from dkim_fixtures import CLEAN, DOMAIN, P, card, requirement, zone  # noqa: E402
from dkim_formatter import dkim_key_usable  # noqa: E402

UNUSABLE = {
    "cut in half": f"v=DKIM1; k=rsa; p={P[:len(P) // 2]}",
    "sha1 only": f"v=DKIM1; k=rsa; h=sha1; p={P}",
    "not for email": f"v=DKIM1; k=rsa; s=calendar; p={P}",
}


@pytest.mark.parametrize("label", sorted(UNUSABLE))
def test_predicate_refuses_the_key(label):
    assert not dkim_key_usable(UNUSABLE[label])


def test_predicate_accepts_working_keys():
    assert dkim_key_usable(CLEAN)
    assert dkim_key_usable(f"k=rsa; p={P}")
    # Test mode and a v= out of place are amber on the card, not unusable.
    assert dkim_key_usable(f"v=DKIM1; k=rsa; t=y; p={P}")
    assert not dkim_key_usable("v=DKIM1; k=rsa; p=")


@pytest.mark.parametrize("label", sorted(UNUSABLE))
def test_no_block_counts_the_key_as_working(audit, label):
    result = audit(zone({"sel1": UNUSABLE[label]}), DOMAIN, dkim_selector="sel1")
    dkim = card(result)
    assert dkim["status"] == "fail"
    assert "receivers cannot use it" in dkim["verdict"]
    assert "Receivers cannot use it" in dkim["explanation"]
    assert requirement(result)["status"] == "not_met"

    res = result["resilience"]
    assert res["mechanisms"]["dkim"]["status"] == "broken", res["mechanisms"]["dkim"]
    assert "DKIM key detected" not in res["mechanisms"]["dkim"]["note"]
    assert res["level"] == "moderate", res
    assert "strongest configuration" not in res["summary"]
    assert "both provide" not in res["summary"]

    ev = result["dmarc_eval"]
    assert ev["dkim_result"] == "no usable key"
    assert ev["dkim_aligned"] is False
    assert "redundant" not in ev["explanation"]
    assert "SPF and DKIM are configured" not in ev["explanation"]

    summary = result["executive_summary"]["deliverability_summary"]
    assert "are all in place" not in summary
    assert "set up correctly" not in summary
    assert "DKIM has a problem" in summary


def test_a_working_key_beside_a_broken_one_still_counts(audit):
    result = audit(zone({"google": CLEAN, "selector1": UNUSABLE["sha1 only"]}), DOMAIN)
    dkim = card(result)
    assert dkim["status"] == "fail"
    assert dkim["verdict"] == "2 DKIM public keys published in DNS"
    assert "Receivers cannot use 1 of them" in dkim["explanation"]
    assert result["resilience"]["mechanisms"]["dkim"]["status"] == "detected"
    assert result["dmarc_eval"]["dkim_result"] == "configured"


def test_a_working_key_is_untouched(audit):
    result = audit(zone({"sel1": CLEAN}), DOMAIN, dkim_selector="sel1")
    assert card(result)["status"] == "pass"
    assert card(result)["verdict"] == "1 DKIM public key published in DNS"
    assert "cannot use" not in card(result)["explanation"]
    assert result["resilience"]["level"] == "high"
    assert result["resilience"]["mechanisms"]["dkim"]["status"] == "detected"
    assert result["dmarc_eval"]["dkim_result"] == "configured"


def test_vendor_panel_says_the_key_does_not_work(audit):
    """The sender map sees a key at google._domainkey and calls Google's DKIM
    set up. The panel now says the key is not a working one."""
    broken = audit(zone({"google": UNUSABLE["cut in half"]}), DOMAIN)
    google = next(v for v in broken["vendors"] if v["name"] == "Google Workspace")
    assert any("google._domainkey.t.test is one receivers cannot use" in m
               for m in google["missing"]), google["missing"]

    working = audit(zone({"google": CLEAN}), DOMAIN)
    google = next(v for v in working["vendors"] if v["name"] == "Google Workspace")
    assert not any("cannot use" in m for m in google["missing"]), google["missing"]
