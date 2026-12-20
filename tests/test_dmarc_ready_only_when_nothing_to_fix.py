""""RFC 9989 Ready" and "No changes needed" only for a record with nothing to fix.

The readiness verdict read only p, retired tags, t and whether rua was
there, so records the card fails, reads as p=none by policy recovery, or
whose rua names no mailbox were called ready beside the card that said so.
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from test_verdict_names_broken_records import _zone

DOMAIN = "ready.example.test"
RUA = f"rua=mailto:d@{DOMAIN}"


def _run(audit, record):
    result = audit(_zone(record, "v=spf1 mx -all", domain=DOMAIN), DOMAIN, dkim_selector="s1")
    return result, {c["name"]: c for c in result["checks"]}["DMARC"]


@pytest.mark.parametrize("record", [
    f"v=DMARC1; p=reject; sp=bogus; {RUA}",
    f"v=DMARC1; p=reject; np=bogus; {RUA}",
    f"v=DMARC1;\u00a0p=reject;\u00a0{RUA}",
    f"v=DMARC1; p=reject; rua=d@{DOMAIN}",
])
def test_no_ready_verdict_for_a_record_with_a_fault(audit, record):
    result, card = _run(audit, record)
    tb = card["tag_breakdown"]
    assert tb["health"]["status"] != "ready", (record, tb["health"])
    assert tb["record_builder"]["mode"] != "ready", record
    assert result["executive_summary"]["dmarcbis_readiness"]["label"] != "Ready", record


def test_a_clean_record_is_still_ready(audit):
    _, card = _run(audit, f"v=DMARC1; p=reject; {RUA}")
    assert card["tag_breakdown"]["health"]["status"] == "ready"
