"""DANE: a TLSA lookup that failed on one MX host says nothing about it.

A query that did not complete is not an answer (the same principle as the
other lookups the audit treats as Not checked). That host is listed as not
checked: not as missing TLSA records, not in the "add TLSA records" fix, and
not in the coverage ratio.
"""
import dns.exception

from conftest import FakeZone

D = "t.test"
GOOD = "ab" * 32


def _audit(audit):
    zone = FakeZone({
        D: {"MX": [(10, f"mx1.{D}"), (20, f"mx2.{D}")], "A": ["192.0.2.10"]},
        f"mx1.{D}": {"A": ["192.0.2.25"]},
        f"mx2.{D}": {"A": ["192.0.2.26"]},
        f"_25._tcp.mx1.{D}": {"TLSA": [(3, 1, 1, GOOD)]},
    }, ad_flag=True)
    zone.fail(f"_25._tcp.mx2.{D}", "TLSA", dns.exception.Timeout())
    result = audit(zone, D, scope="complete")
    return result, next(c for c in result["checks"] if c["name"] == "DANE")


def test_the_failed_host_is_not_called_missing(audit):
    result, card = _audit(audit)
    text = " ".join([card["verdict"], card["fix"] or ""] + [d["text"] for d in card["details"]])
    assert "Add TLSA records for" not in text
    assert "others do not" not in text
    assert "Missing DANE" not in text
    assert f"mx2.{D}" in text and "not checked" in text.lower()


def test_the_failed_host_is_left_out_of_the_coverage_ratio(audit):
    result, card = _audit(audit)
    assert "1/2" not in card["verdict"]
    assert "1/1" in card["verdict"]


def test_no_plan_row_asks_for_tlsa_on_the_failed_host(audit):
    result, card = _audit(audit)
    rows = [i for i in result["security_roadmap"]["items"] if i["protocol"] == "DANE"]
    assert not any(f"mx2.{D}" in str(r) and "Add TLSA" in str(r) for r in rows), rows
