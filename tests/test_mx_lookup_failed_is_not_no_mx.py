"""An MX lookup that did not complete is not "this domain has no MX records".

The MX card said "Not checked", and three other cards then read the unknown
as an absence: SPF went amber "No mail" with a plan row to publish
v=spf1 -all (which would fail SPF for all of a mail domain's real mail), and
MTA-STS and TLS-RPT said "Does not apply". Nothing may be concluded from a
lookup that learned nothing (docs/decisions/2026-09-02-failed-lookup-is-not-a-finding.md).
"""
import io
import os
import sys

import dns.resolver
import pytest
from pypdf import PdfReader

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import pdf_report  # noqa: E402
from conftest import FakeZone  # noqa: E402
from result_transformer import PILL_NOT_APPLICABLE  # noqa: E402

D = "t.test"


def _zone(spf=None, failure=None):
    apex = {"MX": [(10, f"mail.{D}")], "A": ["203.0.113.1"],
            "NS": [f"ns1.{D}", f"ns2.{D}"]}
    if spf:
        apex["TXT"] = [spf]
    zone = FakeZone({
        D: apex,
        f"mail.{D}": {"A": ["203.0.113.25"]},
        f"_dmarc.{D}": {"TXT": [f"v=DMARC1; p=reject; rua=mailto:d@{D}"]},
        f"ns1.{D}": {"A": ["203.0.113.53"]},
        f"ns2.{D}": {"A": ["198.51.100.53"]},
    })
    zone.fail(D, "MX", failure)
    return zone


def _cards(result):
    return {c["name"]: c for c in result["checks"]}


def _plan_text(result):
    rows = result["security_roadmap"]
    rows = rows.get("items", rows) if isinstance(rows, dict) else rows
    return repr(rows)


@pytest.mark.parametrize("failure", [
    None,  # NoNameservers, the SERVFAIL shape
    dns.resolver.LifetimeTimeout(timeout=1.0, errors={}),
])
def test_missing_spf_is_graded_as_for_a_mail_domain(audit, failure):
    result = audit(_zone(failure=failure), D, scope="email_security")
    cards = _cards(result)

    assert cards["MX Records"]["status"] == "unavailable"
    spf = cards["SPF"]
    assert spf["pill_label"] != "No mail", spf["verdict"]
    assert spf["status"] == "fail" and spf["pill_label"] == "Missing"
    text = " ".join([spf["verdict"], spf["explanation"], spf.get("fix") or ""]
                    + [d["text"] for d in spf["details"]])
    assert "no MX records" not in text
    assert "v=spf1 -all" not in text
    assert not any(r.get("value") == "v=spf1 -all" for r in spf.get("fix_records") or [])


@pytest.mark.parametrize("spf", [None, "v=spf1 ip4:203.0.113.25 -all"])
def test_inbound_cards_do_not_say_there_are_no_mx_records(audit, spf):
    result = audit(_zone(spf=spf), D, scope="complete")
    cards = _cards(result)

    for name in ("MTA-STS", "TLS-RPT"):
        card = cards[name]
        assert card["pill_label"] != PILL_NOT_APPLICABLE, (name, card["verdict"])
        assert "No MX records" not in card["verdict"], name
        assert "no MX records" not in card["explanation"], name


def test_the_plan_offers_no_null_spf_and_nothing_built_on_the_unread_mx(audit):
    result = audit(_zone(), D, scope="complete")
    plan = _plan_text(result)

    assert "v=spf1 -all" not in plan
    assert "null SPF" not in plan
    # MTA-STS, TLS-RPT and DANE rows need the MX hosts this audit did not read.
    protocols = {r.get("protocol") for r in result["security_roadmap"]["items"]} \
        if isinstance(result["security_roadmap"], dict) else set()
    assert not protocols & {"MTA-STS", "TLS-RPT", "DANE"}, protocols


def test_resilience_does_not_read_the_unread_mx_as_no_mail(audit):
    result = audit(_zone(), D, scope="email_security")
    res = result["resilience"]

    assert res["level"] != "not_applicable"
    assert res["mechanisms"]["spf"]["status"] == "missing"
    assert "no MX records" not in res["mechanisms"]["spf"]["note"]


def test_the_pdf_repeats_none_of_it(audit):
    result = audit(_zone(), D, scope="email_security")
    pdf = pdf_report.generate_pdf(result)
    text = " ".join(p.extract_text() for p in PdfReader(io.BytesIO(pdf)).pages)
    text = " ".join(text.split())

    assert "No SPF record (no mail)" not in text
    assert "No MX records, so there is no inbound mail to protect" not in text
    assert "v=spf1 -all" not in text


def test_a_finished_lookup_with_no_mx_still_reads_as_no_mx(audit):
    """The control: NoAnswer is an answer."""
    zone = FakeZone({
        D: {"A": ["203.0.113.1"], "NS": [f"ns1.{D}", f"ns2.{D}"]},
        f"_dmarc.{D}": {"TXT": [f"v=DMARC1; p=reject; rua=mailto:d@{D}"]},
        f"ns1.{D}": {"A": ["203.0.113.53"]},
        f"ns2.{D}": {"A": ["198.51.100.53"]},
    })
    cards = _cards(audit(zone, D, scope="complete"))

    assert cards["SPF"]["pill_label"] == "No mail"
    assert cards["MTA-STS"]["pill_label"] == PILL_NOT_APPLICABLE
    assert cards["TLS-RPT"]["pill_label"] == PILL_NOT_APPLICABLE
