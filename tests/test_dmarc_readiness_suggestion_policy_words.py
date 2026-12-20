"""The readiness panel's "same policy" suggestion carries no invalid policy word.

It copied sp=bogus and added np=bogus beside it, and derived np from an
invalid p. It also dropped pct=0 under the label "same policy", which moves
RFC 7489 receivers from quarantine to reject.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from test_verdict_names_broken_records import _zone

DOMAIN = "readiness.example.test"
RUA = f"rua=mailto:d@{DOMAIN}"


def _suggested(audit, record):
    result = audit(_zone(record, "v=spf1 mx -all", domain=DOMAIN), DOMAIN, dkim_selector="s1")
    card = {c["name"]: c for c in result["checks"]}["DMARC"]
    return (card.get("dmarcbis_readiness") or {}).get("suggested_record")


def test_invalid_sp_is_dropped_not_copied_into_np(audit):
    rec = _suggested(audit, f"v=DMARC1; p=reject; sp=bogus; {RUA}")
    assert rec and "bogus" not in rec, rec
    assert "np=reject" in rec


def test_invalid_p_gets_no_derived_np(audit):
    rec = _suggested(audit, f"v=DMARC1; p=bogus; {RUA}")
    assert not rec or "bogus" not in rec, rec


def test_pct_below_100_is_kept_at_the_same_policy(audit):
    rec = _suggested(audit, f"v=DMARC1; p=reject; pct=0; {RUA}")
    assert not rec or "pct=0" in rec, rec
