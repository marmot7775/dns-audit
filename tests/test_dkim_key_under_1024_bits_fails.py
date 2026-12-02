"""An RSA DKIM key under 1024 bits is red, not amber.

RFC 8301 section 3.2: "Verifiers MUST NOT consider signatures using RSA keys
of less than 1024 bits as valid signatures." A 512-bit key had the amber
pill, a plan row ending "It still works", the DKIM requirement met and
resilience high, on a card whose own detail line said the key fails now.
CLAUDE.md keeps amber for a 1024-bit key and makes a broken record red.
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from dkim_fixtures import DOMAIN, card, plan_rows, requirement, rsa_p, texts, zone  # noqa: E402
from dkim_formatter import dkim_key_usable  # noqa: E402


@pytest.mark.parametrize("bits", [512, 768])
def test_key_under_1024_bits_is_rejected_today(audit, bits):
    record = f"v=DKIM1; k=rsa; p={rsa_p(bits)}"
    assert not dkim_key_usable(record)
    result = audit(zone({"sel1": record}), DOMAIN, dkim_selector="sel1")
    dkim = card(result)
    assert dkim["status"] == "fail"
    assert dkim["pill_label"] == "Needs fixing"
    line = next(d for d in dkim["details"] if d["text"].startswith("sel1:"))
    assert line["type"] == "error"
    assert f"{bits}-bit RSA key. Under 1024 bits." in line["text"]
    assert "Replace" in dkim["fix"] and "RFC 8301" in dkim["fix"]
    assert "fails DKIM today" in dkim["fix"]

    rows = plan_rows(result)
    assert len(rows) == 1, rows
    row = rows[0]
    assert row["priority"] == "critical"
    assert row["action"] == "Replace the DKIM key that is too small with a 2048-bit key"
    assert "It still works" not in row["plain_head"]
    assert "Receivers reject its signatures" in row["plain_head"]
    everything = " ".join(texts(result)) + " ".join(
        (i.get("plain_head") or "") + (i.get("action") or "")
        for i in result["security_roadmap"]["items"])
    assert "It still works" not in everything
    assert "shorter than recommended" not in everything

    assert requirement(result)["status"] == "not_met"
    assert result["resilience"]["level"] != "high"
    assert result["resilience"]["mechanisms"]["dkim"]["status"] == "broken"
    assert "are all in place" not in result["executive_summary"]["deliverability_summary"]

    key_row = dkim["dkim_deep"]["keys"][0]
    assert key_row["rotation_status"] == "Replace"
    assert "Rotate sel1" not in dkim["dkim_deep"]["rotation_guidance"]
    assert "Replace sel1" in dkim["dkim_deep"]["rotation_guidance"]


def test_a_1024_bit_key_stays_amber_and_working(audit):
    record = f"v=DKIM1; k=rsa; p={rsa_p(1024)}"
    assert dkim_key_usable(record)
    result = audit(zone({"sel1": record}), DOMAIN, dkim_selector="sel1")
    dkim = card(result)
    assert dkim["status"] == "warn"
    row = plan_rows(result)[0]
    assert row["action"] == "Rotate the weak DKIM key to 2048-bit"
    assert row["plain_head"].endswith("It still works.")
    assert requirement(result)["status"] == "met"
    assert result["resilience"]["mechanisms"]["dkim"]["status"] == "detected"
