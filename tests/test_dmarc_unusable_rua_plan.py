"""An rua that cannot receive reports gets the "Add aggregate reporting" row.

rua=mailto:, a bare address and an https URI leave receivers nowhere to send
aggregate reports (#361 made these amber). The card still listed reporting
as configured, the plan's only DMARC row was the low np row, and its record
copied the broken URI. RFC 9989 section 4.7 and the ABNF in section 4.8.
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import plan_records
from test_verdict_names_broken_records import _zone

DOMAIN = "unusable-rua.example.test"
BROKEN = ["rua=mailto:", f"rua=d@{DOMAIN}", f"rua=https://{DOMAIN}/r"]


def _run(audit, record):
    result = audit(_zone(record, "v=spf1 mx -all", domain=DOMAIN), DOMAIN, dkim_selector="s1")
    card = {c["name"]: c for c in result["checks"]}["DMARC"]
    return result, card


@pytest.mark.parametrize("rua", BROKEN)
def test_unusable_rua_gets_the_reporting_row(audit, rua):
    result, card = _run(audit, f"v=DMARC1; p=reject; {rua}")
    assert card["status"] == "warn"
    good = [d["text"] for d in card["details"] if d["type"] == "good"]
    assert not any("Aggregate reporting (rua)" in t and "configured" in t for t in good), good
    assert not any("all authorized" in t for t in good), good
    items = result["security_roadmap"]["items"]
    rows = [i for i in items if i["action"] == "Add aggregate reporting (rua=)"]
    assert rows, [i["action"] for i in items]
    assert plan_records.RUA_PLACEHOLDER in rows[0]["record"]
    for i in items:
        if i.get("protocol") == "DMARC" and i.get("record"):
            assert rua not in i["record"].split("; "), (i["action"], i["record"])


def test_p_none_with_unusable_rua_is_not_told_to_wait_for_reports(audit):
    result, _ = _run(audit, "v=DMARC1; p=none; rua=mailto:")
    actions = [i["action"] for i in result["security_roadmap"]["items"]]
    assert "Progress from p=none to enforcement" not in actions or \
        "Add aggregate reporting (rua=)" in actions
