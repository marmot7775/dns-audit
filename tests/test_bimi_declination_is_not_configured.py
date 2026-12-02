"""A BIMI declination record is a choice not to show a logo, not a setup.

proton.me publishes v=BIMI1; l=; a=; (through a CNAME to protonmail.ch).
The BIMI draft calls that a declination to publish. On 2026-11-28 the card
graded it a green Pass, "Record found", and protocol coverage counted BIMI
as configured (9/9). It now reads Declined, grey, and is not counted.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from test_verdict_names_broken_records import _zone  # noqa: E402

DOMAIN = "bimi-declined.test"
DMARC = "v=DMARC1; p=quarantine; rua=mailto:dmarc@bimi-declined.test"


def _run(audit, bimi):
    extra = {f"default._bimi.{DOMAIN}": {"TXT": [bimi]}} if bimi else None
    return audit(_zone(DMARC, "v=spf1 mx -all", domain=DOMAIN, extra=extra),
                 DOMAIN, dkim_selector="s1")


def _bimi(result):
    return next(c for c in result["checks"] if c["name"] == "BIMI")


def test_declination_is_declined_not_pass(audit):
    card = _bimi(_run(audit, "v=BIMI1; l=; a=;"))

    assert card["status"] == "absent"
    assert card["pill_label"] == "Declined"
    assert card["configured"] is False
    assert card["fix"] is None


def test_bare_declination_spelling_reads_the_same(audit):
    assert _bimi(_run(audit, "v=BIMI1;"))["pill_label"] == "Declined"


def test_declination_is_not_counted_in_coverage(audit):
    declined = _run(audit, "v=BIMI1; l=; a=;")["executive_summary"]["protocol_coverage"]
    nothing = _run(audit, None)["executive_summary"]["protocol_coverage"]

    assert declined == nothing


def test_declination_gets_no_roadmap_item(audit):
    items = _run(audit, "v=BIMI1; l=; a=;")["security_roadmap"]["items"]

    assert not [i for i in items if i.get("protocol") == "BIMI"]


def test_a_logo_record_is_still_configured(audit):
    card = _bimi(_run(audit, "v=BIMI1; l=https://bimi-declined.test/logo.svg;"))

    assert card["configured"] is True
    assert card.get("pill_label") != "Declined"
