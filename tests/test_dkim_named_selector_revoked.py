"""A named selector that is revoked does not count as working DKIM.

sel1 publishes "v=DKIM1; k=rsa; p=", a revoked key (RFC 6376 section 3.6.1).
The card said the selector signs nothing, while the requirements checklist
marked DKIM met, the plan row said "Your email signatures work but could be
stronger" and the summary said "SPF, DKIM, and DMARC are all in place".
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from dkim_fixtures import CLEAN, DOMAIN, card, plan_rows, requirement, zone  # noqa: E402


def test_revoked_named_selector_is_not_working_dkim(audit):
    result = audit(zone({"sel1": "v=DKIM1; k=rsa; p="}), DOMAIN, dkim_selector="sel1")
    dkim = card(result)
    assert dkim["status"] == "warn"
    assert dkim["verdict"] == "Selector 'sel1' is published but retired"
    assert "signs nothing" in dkim["explanation"]

    row = requirement(result)
    assert row["status"] == "unknown", row
    assert row["note"] == ("The selector you named is retired. Enter the selector your "
                           "mail is signed with to check it.")
    assert "meets all" not in result["sender_requirements"]["summary"]

    rows = plan_rows(result)
    assert len(rows) == 1, rows
    assert rows[0]["plain_head"] == "The selector you named is retired and signs nothing."
    assert not any("signatures work" in (i.get("plain_head") or "")
                   for i in result["security_roadmap"]["items"])

    summary = result["executive_summary"]["deliverability_summary"]
    assert "are all in place" not in summary
    assert "retired and signs nothing" in summary

    # These two were right already and stay so.
    assert result["resilience"]["mechanisms"]["dkim"]["status"] == "inconclusive"
    assert result["dmarc_eval"]["dkim_result"] == "none"


def test_live_named_selector_still_meets_the_requirement(audit):
    result = audit(zone({"sel1": CLEAN}), DOMAIN, dkim_selector="sel1")
    assert requirement(result)["status"] == "met"
    assert not card(result).get("no_live_key")
