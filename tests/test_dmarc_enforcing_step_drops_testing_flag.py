"""The step that moves p=none to enforcement takes t=y out.

t=y asks RFC 9989 receivers to take no action (section 4.7). The progress
step kept it, so the record it proposed, "p=quarantine; ...; t=y", is one the
DMARC card itself grades as not enforcing.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from test_verdict_names_broken_records import _zone

DOMAIN = "testing-flag.example.test"
RUA = f"rua=mailto:d@{DOMAIN}"


def test_progress_step_removes_t_y(audit):
    result = audit(_zone(f"v=DMARC1; p=none; {RUA}; t=y", "v=spf1 mx -all", domain=DOMAIN),
                   DOMAIN, dkim_selector="s1")
    recs = [r for i in result["security_roadmap"]["items"]
            if i.get("_kind") == "dmarc_enforce" or i.get("action") == "Progress from p=none to enforcement"
            for r in i.get("records") or []]
    assert recs, [i["action"] for i in result["security_roadmap"]["items"]]
    rec = recs[0]
    assert rec.get("enforcing")
    assert rec["value"] and "p=quarantine" in rec["value"], rec
    assert "t=y" not in rec["value"], rec
