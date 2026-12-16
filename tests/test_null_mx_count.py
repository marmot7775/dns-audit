"""More than one null MX record is its own error (RFC 7505 section 3).

A null MX must be the only MX record. With "0 ." and "10 ." and no real
host, both the check and the card said the null MX used the wrong
preference, which named the wrong problem: one of them is at 0.
"""
import pytest

DOMAIN = "t.test"


def _mx(audit, mx):
    zone = {DOMAIN: {"MX": mx, "NS": [f"ns1.{DOMAIN}", f"ns2.{DOMAIN}"],
                     "TXT": ["v=spf1 -all"]}}
    result = audit(zone, DOMAIN)
    return next(c for c in result["checks"] if c["name"] == "MX Records")


def _texts(card):
    return " ".join([card.get("verdict") or "", card.get("explanation") or ""]
                    + [d.get("text", "") for d in card.get("details", [])])


def test_two_null_mx_records_are_reported_as_more_than_one(audit):
    card = _mx(audit, [(0, "."), (10, ".")])
    assert card["status"] == "fail"
    assert card["verdict"] == "More than one null MX record published"
    text = _texts(card)
    assert "wrong preference" not in text
    assert "uses another preference" not in text
    assert "Null MX at preference" not in text
    assert "2 null MX records, at preferences 0, 10" in text, text


def test_one_null_mx_at_the_wrong_preference_keeps_its_wording(audit):
    card = _mx(audit, [(10, ".")])
    assert card["verdict"] == "Null MX published with the wrong preference"
