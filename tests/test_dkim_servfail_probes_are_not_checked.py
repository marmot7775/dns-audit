"""Selector probes that all end in SERVFAIL were not "checked".

The sweep already said so for dropped queries and timeouts (the nameservers
stopped answering). When every probe got SERVFAIL instead (dnspython raises
NoNameservers), the card, the requirements row, the plan summary and the
PDF said the names were checked and no key was found. No probe got an
answer, so the search did not complete.
"""
import io
import os
import re
import sys

import dns.resolver
from pypdf import PdfReader

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pdf_report  # noqa: E402
import spf_intelligence  # noqa: E402
from conftest import FakeZone, fake_dns  # noqa: E402
from dkim_fixtures import CLEAN, DOMAIN, card, records, requirement, texts  # noqa: E402


class _ServfailZone(FakeZone):
    """Every TXT query under _domainkey gets SERVFAIL, except the names in
    `answering`. The rest of the zone is healthy."""

    def __init__(self, zone_records, answering=()):
        super().__init__(zone_records)
        self._answering = {f"{s}._domainkey.{DOMAIN}" for s in answering}
        self.servfails = 0

    def resolve(self, name, rdtype="A", *args, **kwargs):
        key = self._key(name, rdtype)
        if (key[1] == "TXT" and key[0].endswith(f"_domainkey.{DOMAIN}")
                and key[0] not in self._answering):
            self.servfails += 1
            raise dns.resolver.NoNameservers()
        return super().resolve(name, rdtype, *args, **kwargs)


def test_sweep_counts_servfail_as_unanswered():
    zone = _ServfailZone(records())
    with fake_dns(zone):
        raw = spf_intelligence.smart_dkim_check(DOMAIN, "v=spf1 ip4:192.0.2.1 -all")
    assert zone.servfails > 0
    assert raw["tested_count"] == 0
    assert raw["failed_count"] == raw["unanswered_count"] > 0
    assert raw["timed_out"] is True
    assert raw["stopped_reason"] == "queries_failed"


def test_card_says_the_search_did_not_complete(audit):
    result = audit(_ServfailZone(records()), DOMAIN)
    dkim = card(result)
    assert dkim["status"] == "unavailable"
    assert dkim["verdict"] == "DKIM discovery did not finish"
    assert not any("no public key found" in t for t in texts(result)), texts(result)
    assert any(t.startswith("Selector discovery did not finish:") and "error" in t
               for t in texts(result)), texts(result)
    assert "SERVFAIL" in dkim["explanation"]
    assert "incomplete search" in dkim["explanation"]

    row = requirement(result)
    assert row["status"] == "unknown"
    assert row["note"] == ("The selector search could not be completed. Enter your "
                           "selector to check it.")

    plan = result["security_roadmap"]["summary"]
    assert "cannot be enumerated" not in plan
    assert "The DKIM selector search did not finish" in plan
    summary = result["executive_summary"]["deliverability_summary"]
    assert "cannot be enumerated" not in summary
    assert "The DKIM selector search did not finish" in summary
    assert "unanswered" in result["resilience"]["mechanisms"]["dkim"]["note"]

    text = " ".join(" ".join((p.extract_text() or "").split()) for p in
                    PdfReader(io.BytesIO(pdf_report.generate_pdf(result))).pages)
    assert re.search(r"Not checked:[^()]*DKIM[^()]*\(the lookup did not complete\)", text)
    assert "Not confirmed: DKIM" not in text


def test_a_key_that_answers_is_still_found(audit):
    result = audit(_ServfailZone(records({"google": CLEAN}), answering=["google"]), DOMAIN)
    dkim = card(result)
    assert dkim["status"] == "pass", dkim["verdict"]


def test_a_completed_search_keeps_the_not_confirmed_line(audit):
    result = audit(FakeZone(records()), DOMAIN)
    dkim = card(result)
    assert dkim["verdict"] == "DKIM could not be confirmed by probing"
    assert any(t.startswith("Checked ") and "no public key found" in t for t in texts(result))
    assert "cannot be enumerated" in result["security_roadmap"]["summary"]
    text = " ".join(" ".join((p.extract_text() or "").split()) for p in
                    PdfReader(io.BytesIO(pdf_report.generate_pdf(result))).pages)
    assert "Not confirmed: DKIM" in text
