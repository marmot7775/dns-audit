"""Verdicts and PDF pages that contradicted the rest of the report.

Issues #393 to #400, found by reading reports for real shapes of domain:

- Only the SPF lookup fails: the headline said email authentication "was not
  assessed" beside a passing DMARC card and a green tile.
- No MX and no SPF: the requirements row said "Not confirmed", the wording
  for a lookup that did not complete, when the audit had confirmed the
  record is absent.
- An unauthorized rua made the Reporting vector red (no rua at all is
  amber), and its sentence printed under "Easiest path to spoofing".
- The PDF printed counts the page hides, "0 of 0" for "n/a", a footer that
  overprinted the page number, a policy file split across pages, article
  references with no address, blank glyphs, and an About page that claimed
  checks a scoped run never made.
"""
import io
import os
import re
import subprocess
import sys

import pytest
from pypdf import PdfReader

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pdf_report
from conftest import FakeZone
from test_dmarc_grades import _DKIM_P

D = "agree.test"
RUA = f"rua=mailto:d@{D}"
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _zone(dmarc=f"v=DMARC1; p=reject; {RUA}", spf="v=spf1 mx -all", mx=True, domain=D,
          extra=None):
    records = {
        domain: {"A": ["192.0.2.9"], "NS": [f"ns1.{domain}", f"ns2.{domain}"]},
        f"ns1.{domain}": {"A": ["203.0.113.53"]},
        f"ns2.{domain}": {"A": ["198.51.100.53"]},
        f"s1._domainkey.{domain}": {"TXT": ["v=DKIM1; k=rsa; p=" + _DKIM_P]},
    }
    if mx is True:
        records[domain]["MX"] = [(10, f"mx1.{domain}"), (20, f"mx2.{domain}")]
        records[f"mx1.{domain}"] = {"A": ["203.0.113.11"]}
        records[f"mx2.{domain}"] = {"A": ["203.0.113.12"]}
    elif mx:
        records[domain]["MX"] = mx
    if spf:
        records[domain]["TXT"] = [spf]
    if dmarc:
        records[f"_dmarc.{domain}"] = {"TXT": [dmarc]}
    records.update(extra or {})
    return FakeZone(records)


def _card(result, name):
    return {c["name"]: c for c in result["checks"]}[name]


def _pages(result):
    reader = PdfReader(io.BytesIO(pdf_report.generate_pdf(result)))
    return [" ".join((p.extract_text() or "").split()) for p in reader.pages]


def _text(result):
    return " ".join(_pages(result))


def _surface(result):
    return _card(result, "DMARC")["attack_surface"]


def _reporting(result):
    return next(v for v in _surface(result)["vectors"] if v["name"] == "Reporting Intelligence")


# ---------------------------------------------------------------
# #395: one failed lookup is not "authentication was not assessed"
# ---------------------------------------------------------------

def test_a_failed_spf_lookup_names_spf_and_what_was_read(audit):
    zone = _zone()
    zone.fail(D, "TXT")
    result = audit(zone, D, dkim_selector="s1")
    es = result["executive_summary"]
    assert _card(result, "SPF")["status"] == "unavailable"
    assert _card(result, "DMARC")["status"] == "pass"
    assert _card(result, "DKIM")["status"] == "pass"
    assert es["verdict"] == (
        "The SPF lookup did not complete, so this report cannot say whether that record "
        "exists. DMARC and DKIM were read and are in place. Run the audit again to read "
        "the rest.")
    assert "was not assessed" not in es["verdict"]
    assert es["headline"] == es["verdict"]
    # The tile stands, and says what it rests on.
    assert es["spoofing_protection"]["label"] == "Full"
    assert es["spoofing_protection"]["detail"] == "By the DMARC policy. SPF was not read"
    assert es["verdict"] in _text(result)


def test_every_auth_lookup_failing_keeps_the_blanket_sentence(audit):
    zone = _zone()
    zone.fail(D, "TXT")
    zone.fail(f"_dmarc.{D}", "TXT")
    zone.fail(f"s1._domainkey.{D}", "TXT")
    verdict = audit(zone, D, dkim_selector="s1")["executive_summary"]["verdict"]
    assert "was not assessed" in verdict
    assert "were read" not in verdict and "was read" not in verdict


def test_a_read_card_that_fails_is_not_called_in_place(audit):
    zone = _zone(dmarc=None)
    zone.fail(D, "TXT")
    verdict = audit(zone, D, dkim_selector="s1")["executive_summary"]["verdict"]
    assert "DMARC was read and needs fixing." in verdict
    assert "DKIM was read and is in place." in verdict


# ---------------------------------------------------------------
# #397: an absent SPF record is not met, not "Not confirmed"
# ---------------------------------------------------------------

def test_no_spf_on_a_domain_with_no_mx_is_not_met(audit):
    result = audit(_zone(dmarc=None, spf=None, mx=False), D, scope="deliverability")
    spf = _card(result, "SPF")
    assert (spf["status"], spf["verdict"]) == ("warn", "No SPF record (no mail)")
    req = result["sender_requirements"]
    row = next(r for r in req["rows"] if r["key"] == "spf")
    assert row["status"] == "not_met"
    assert row["note"] == "No record found. See the SPF card."
    assert req["not_met"] == 2
    assert req["summary"].startswith("Your DNS misses 2 of the 3 requirements")
    assert "SPF record published No record found. See the SPF card. Not met" in _text(result)


def test_an_spf_lookup_that_did_not_complete_stays_unknown(audit):
    zone = _zone()
    zone.fail(D, "TXT")
    result = audit(zone, D, dkim_selector="s1", scope="deliverability")
    row = next(r for r in result["sender_requirements"]["rows"] if r["key"] == "spf")
    assert row["status"] == "unknown"
    assert row["note"] == "The lookup did not complete. Run the audit again."


# ---------------------------------------------------------------
# #394: reporting is amber and is not a path to spoofing
# ---------------------------------------------------------------

def test_an_unauthorized_rua_is_no_worse_than_no_rua(audit):
    unauthorized = audit(_zone(dmarc="v=DMARC1; p=reject; rua=mailto:x@vendor.test"), D)
    none = audit(_zone(dmarc="v=DMARC1; p=reject"), D)
    for result in (unauthorized, none):
        assert _card(result, "DMARC")["status"] == "warn"
        vector = _reporting(result)
        assert (vector["status"], vector["color"]) == ("partial", "amber")
        surface = _surface(result)
        assert surface["overall"]["color"] == "amber"
        assert surface["attacker_path"] == ""
        assert "Easiest path to spoofing" not in _text(result)
    assert _surface(unauthorized)["overall"]["summary"] == (
        "Some of your DMARC reports are not delivered.")
    assert "Reports to an unauthorized destination are dropped." in _text(unauthorized)


def test_a_spoofing_route_still_gets_its_path(audit):
    surface = _surface(audit(_zone(dmarc=f"v=DMARC1; p=none; {RUA}"), D))
    assert surface["attacker_path"].startswith("The easiest path to spoofing this domain")


def test_the_page_colours_the_path_box_from_the_block():
    with open(os.path.join(REPO, "static", "app.js"), encoding="utf-8") as f:
        js = f.read()
    with open(os.path.join(REPO, "static", "style.css"), encoding="utf-8") as f:
        css = f.read()
    assert 'class="as-attacker as-attacker-${safeClass(as.overall.color)}"' in js
    rule = re.search(r"\.as-attacker-amber\s*\{([^}]*)\}", css).group(1)
    assert "var(--warn-bg)" in rule and "var(--warn)" in rule


# ---------------------------------------------------------------
# #396: the PDF hides the counts the page hides
# ---------------------------------------------------------------

def test_nothing_to_fix_is_not_followed_by_a_count(audit):
    zone = _zone(spf="v=spf1 -all", mx=[(0, ".")])
    result = audit(zone, D)
    es = result["executive_summary"]
    assert es["headline"].endswith("Nothing to fix.")
    assert es["hide_counts"] is True
    assert not re.search(r"Nothing to fix\. \d+ [A-Z]", _pages(result)[0])


def test_a_failed_dmarc_lookup_shows_no_counts(audit):
    zone = _zone()
    zone.fail(f"_dmarc.{D}", "TXT")
    result = audit(zone, D, dkim_selector="s1")
    assert result["executive_summary"]["hide_counts"] is True
    assert not re.search(r"Run the audit again\. \d+ [A-Z]", _pages(result)[0])


def test_a_domain_with_work_to_do_keeps_its_counts(audit):
    result = audit(_zone(dmarc=f"v=DMARC1; p=none; {RUA}"), D)
    assert result["executive_summary"]["hide_counts"] is False
    assert pdf_report._tier_bar(result, pdf_report._styles()) is not None
    # A result cached before the field existed gets the rule from the PDF.
    assert pdf_report._counts_hidden({"headline": "All closed. Nothing to fix."}) is True
    assert pdf_report._counts_hidden({"biggest_risk_severity": "unknown"}) is True
    assert pdf_report._counts_hidden({"headline": "Work to do."}) is False


def test_coverage_with_nothing_counted_prints_na(audit):
    zone = _zone()
    for name, rtype in ((D, "TXT"), (f"_dmarc.{D}", "TXT"), (D, "MX"), (D, "NS"),
                        (f"s1._domainkey.{D}", "TXT")):
        zone.fail(name, rtype)
    result = audit(zone, D, dkim_selector="s1")
    result["executive_summary"]["protocol_coverage"] = {"configured": 0, "total": 0}
    text = _text(result)
    assert "0 of 0" not in text
    assert "n/a" in text


# ---------------------------------------------------------------
# #398: footer fits, a copied value stays whole
# ---------------------------------------------------------------

def test_a_long_domain_does_not_overprint_the_page_number():
    from reportlab.lib.pagesizes import letter
    from reportlab.pdfbase import pdfmetrics

    drawn = {}

    class _Canvas:
        def setFont(self, *a): pass
        def setFillColor(self, *a): pass
        def setStrokeColor(self, *a): pass
        def setLineWidth(self, *a): pass
        def line(self, *a): pass
        def stringWidth(self, text, font, size):
            return pdfmetrics.stringWidth(text, font, size)
        def drawString(self, x, y, text): drawn["left"] = (x, text)
        def drawRightString(self, x, y, text): drawn["right"] = (x, text)

    class _Doc:
        page = 12

    long_domain = ".".join(["a-fairly-long-subdomain-label"] * 3) + ".example-platform.test"
    assert len(long_domain) > 95
    tpl = next(v for k, v in vars(pdf_report).items()
               if isinstance(v, type) and hasattr(v, "on_page"))
    tpl(long_domain, "November 14, 2026 at 05:38 UTC").on_page(_Canvas(), _Doc())
    x, line = drawn["left"]
    font = pdf_report.FONTS["sans"]
    page_x = drawn["right"][0] - pdfmetrics.stringWidth(drawn["right"][1], font, 8)
    assert x + pdfmetrics.stringWidth(line, font, 8) < page_x
    assert "..." in line and line.endswith("05:38 UTC")
    assert x + pdfmetrics.stringWidth(line, font, 8) < letter[0]

    tpl("short.test", "now").on_page(_Canvas(), _Doc())
    assert drawn["left"][1] == "dns-audit.com  |  short.test  |  now"


def test_records_to_change_breaks_between_rows_only():
    from reportlab.lib.units import inch
    from reportlab.platypus import Paragraph

    S = pdf_report._styles()
    rows = [[Paragraph(f"row {i}<br/>second line<br/>third line", S["body"])] for i in range(12)]
    table = pdf_report._WholeRowTable(rows, colWidths=[6 * inch])
    table.wrap(6 * inch, 10 * inch)
    row_h = table._rowHeights[0]
    parts = table.split(6 * inch, row_h * 2.5)
    assert table.splitInRow == 0
    assert len(parts) == 2 and len(parts[0]._cellvalues) == 2

    # A row taller than a page still splits, or the PDF endpoint returns 500.
    tall = [[Paragraph("<br/>".join(["line"] * 80), S["body"])]]
    table = pdf_report._WholeRowTable(tall, colWidths=[6 * inch])
    table.wrap(6 * inch, 9 * inch)
    assert table.split(6 * inch, 9 * inch)
    assert table.splitInRow == 1


def test_the_mta_sts_policy_file_is_on_one_page(audit):
    result = audit(_zone(dmarc=f"v=DMARC1; p=none; {RUA}", domain="pnone.test"), "pnone.test")
    pages = _pages(result)
    holders = [p for p in pages if "version: STSv1" in p and "Records to change" in " ".join(pages)]
    assert holders, "the change set lists no MTA-STS policy file"
    for page in pages:
        if "version: STSv1" in page and "mode: testing" in page:
            assert "max_age:" in page


# ---------------------------------------------------------------
# #400: article links keep their address, unprintable characters show
# ---------------------------------------------------------------

def test_an_article_link_keeps_its_address():
    html = 'TLSA records. <a href="/articles/dane">DANE for email in 2026</a> covers it.'
    assert pdf_report._strip_html(html) == (
        "TLSA records. DANE for email in 2026 (https://dns-audit.com/articles/dane) covers it.")
    # An outside reference is named in the text already.
    rfc = '<a href="https://datatracker.ietf.org/doc/html/rfc8659">RFC 8659</a>'
    assert pdf_report._strip_html(rfc) == "RFC 8659"


def test_the_dane_article_address_is_in_the_pdf(audit):
    text = _text(audit(_zone(), D, dkim_selector="s1"))
    assert "https://dns-audit.com/articles/dane" in text.replace(" ", "")


def test_a_character_the_fonts_lack_prints_as_an_escape(audit):
    assert pdf_report._safe("rua=mailto:报告@glyph.test") == (
        "rua=mailto:\\u62a5\\u544a@glyph.test")
    assert pdf_report._safe("café ✓ <b>") == "café ✓ &lt;b&gt;"
    result = audit(_zone(dmarc="v=DMARC1; p=none; rua=mailto:报告@" + D), D)
    text = _text(result)
    assert "\\u62a5\\u544a@" in text.replace(" ", "")
    assert "\x00" not in text


# ---------------------------------------------------------------
# #393: a scoped About page claims only what ran
# ---------------------------------------------------------------

def test_a_dns_security_report_does_not_claim_email_checks(audit):
    result = audit(_zone(), D, scope="dns_security")
    about = _pages(result)[-1]
    assert "DMARC audited" not in about
    assert "DNS security report" in about
    assert "tree walk" not in about
    assert "SPF evaluation" not in about
    assert "MTA-STS policy file" not in about and "BIMI logo" not in about
    assert "DANE validation checks TLSA records" in about
    assert f"https://dns-audit.com/?d={D}&scope=dns_security" in about.replace(" ", "")


def test_a_full_report_keeps_its_banner_and_methods(audit):
    result = audit(_zone(), D, dkim_selector="s1")
    about = _pages(result)[-1]
    assert "DMARC audited against RFC 9989 and 9990" in about
    assert "DNS tree walk per RFC 9989" in about
    assert "SPF evaluation tracks lookup counts" in about
    assert result["dkim_selector"] == "s1"
    assert f"https://dns-audit.com/?d={D}&sel=s1" in about.replace(" ", "")
    assert "scope=" not in about


def test_the_retest_link_carries_scope_and_selector(audit):
    result = audit(_zone(), D, scope="deliverability", dkim_selector="s1")
    assert pdf_report._retest_url(result) == (
        f"https://dns-audit.com/?d={D}&scope=deliverability&sel=s1")
    assert pdf_report._retest_url({"domain": D}) == f"https://dns-audit.com/?d={D}"
    # A selector that would not pass the page's own rule is left out.
    assert pdf_report._retest_url({"domain": D, "dkim_selector": "a&b=c"}) == (
        f"https://dns-audit.com/?d={D}")


# ---------------------------------------------------------------
# #399: the command-line preview is a real audit
# ---------------------------------------------------------------

def test_the_cli_sample_is_what_the_engine_produces():
    result = pdf_report._sample_result()
    assert result["executive_summary"].get("headline")
    assert result.get("scope") == "complete"
    text = _text(result)
    assert "Not configured" not in text
    assert "Optional, not set up" in text
    tiers = {i["action"]: i["priority"] for i in result["security_roadmap"]["items"]}
    assert all(p != "critical" for a, p in tiers.items() if "p=none" in a)
