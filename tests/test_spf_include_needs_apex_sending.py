"""The SPF card asks for a vendor's include only when the vendor is seen
sending with the domain itself.

Two wrong suggestions from live audits on 2026-11-28:

wordpress.org: Google Workspace shows up only at events.wordpress.org (its
MX, SPF and DKIM key are all there), and the apex receives at its own
servers. The card told wordpress.org to add include:_spf.google.com to the
apex record, which would authorize Google for mail nobody sends through it.
A vendor seen only at subdomains gets nothing on the apex card.

python.org: Mailjet's only record is a DKIM key. A key proves Mailjet signs
as python.org, not that it puts python.org in the envelope sender, the
address SPF checks; Mailjet sends with a bounce domain of its own unless set
up otherwise. The card said to add include:spf.mailjet.com as if it were
missing. It now says the include belongs in the record only if Mailjet
sends that way. A mailbox provider that receives at the MX and signs with
its own key keeps the plain include (test_spf_mx_only_vendor).
"""
import os
import sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sendermap.model import (Claim, Evidence, Kind, Need, Role, Run, SenderMap,  # noqa: E402
                             Service, Setup, SetupItem, State, Tier)

import audit_engine  # noqa: E402
from audit_engine import _format_vendors, _seen_only_below, _signs_only  # noqa: E402

AT = datetime(2026, 11, 28, tzinfo=timezone.utc)


def _service(name, category, tier, claims, setup_where):
    setup = Setup(name, setup_where, (
        SetupItem("spf", Need.REQUIRED, State.MISSING, (), f"TXT at {setup_where}", "no include"),
    ), False)
    return Service(name, category, tier, Role.SENDER, tuple(claims), (setup,))


def _claim(name, kind, where, rtype, record):
    return Claim(name, kind, where, Evidence(where, rtype, record, AT))


def _zone(domain):
    return {
        domain: {"TXT": ["v=spf1 ip4:203.0.113.0/24 -all"],
                 "MX": [(10, f"mail.{domain}")], "A": ["203.0.113.1"]},
        f"mail.{domain}": {"A": ["203.0.113.2"]},
        "_dmarc." + domain: {"TXT": [f"v=DMARC1; p=reject; rua=mailto:d@{domain}"]},
        "_spf.google.com": {"TXT": ["v=spf1 ip4:35.190.247.0/24 ~all"]},
        "spf.mailjet.com": {"TXT": ["v=spf1 ip4:87.253.232.0/21 ~all"]},
    }


def _spf_fix(audit, monkeypatch, domain, sender_map):
    monkeypatch.setattr(audit_engine, "map_senders", lambda d, budget: sender_map)
    result = audit(_zone(domain), domain, scope="email_security")
    card = next(c for c in result["checks"] if c["name"] == "SPF")
    vendors = {v["name"]: v for v in result["vendors"]}
    return card.get("fix") or "", vendors


def _wordpress_like(domain):
    sub = f"events.{domain}"
    google = _service("Google Workspace", "Mailbox", Tier.IN_USE, [
        _claim("Google Workspace", Kind.SUBDOMAIN_MX, sub, "MX", "1 aspmx.l.google.com"),
        _claim("Google Workspace", Kind.SPF_INCLUDE, sub, "TXT", "v=spf1 include:_spf.google.com ~all"),
        _claim("Google Workspace", Kind.DKIM_NAME, sub, "TXT", "v=DKIM1; k=rsa; p=MIIB"),
    ], sub)
    return SenderMap(domain, (google,), Run(AT, 0.1, 1, "system"))


def _python_like(domain):
    mailjet = _service("Mailjet", "Email service", Tier.CONFIGURED, [
        _claim("Mailjet", Kind.DKIM_CNAME, domain, "TXT", "v=DKIM1; k=rsa; p=MIIB"),
    ], domain)
    return SenderMap(domain, (mailjet,), Run(AT, 0.1, 1, "system"))


def test_a_vendor_seen_only_at_a_subdomain_gets_nothing_on_the_apex_card(audit, monkeypatch):
    domain = "wp.test"
    fix, vendors = _spf_fix(audit, monkeypatch, domain, _wordpress_like(domain))
    assert "Google Workspace" in vendors
    assert "include:_spf.google.com" not in fix, fix
    assert "Google Workspace" not in fix, fix


def test_a_vendor_seen_only_by_its_dkim_key_gets_a_conditional_note(audit, monkeypatch):
    domain = "py.test"
    fix, vendors = _spf_fix(audit, monkeypatch, domain, _python_like(domain))
    assert "Mailjet" in vendors
    assert "Suggested SPF record" not in fix, fix
    assert "Detected services" not in fix, fix
    assert "Signing your mail:</strong> Mailjet" in fix, fix
    assert "If it does, its include (include:spf.mailjet.com) belongs" in fix, fix


def test_the_vendor_panel_says_the_same_for_a_key_only_vendor():
    domain = "py.test"
    [row] = _format_vendors(_python_like(domain))
    assert row["missing"] == [
        f"Mailjet signs your mail with a DKIM key. If it also sends with your domain "
        f"as the envelope sender, its include belongs in your SPF record at {domain}."]


def test_helpers_read_where_each_signal_serves():
    apex = "example.org"
    below = {"signals": [{"source": "SPF", "where": "events.example.org"},
                         {"source": "DKIM", "where": "events.example.org"}]}
    both = {"signals": [{"source": "DKIM", "where": "Example.org."},
                        {"source": "SPF", "where": "events.example.org"}]}
    assert _seen_only_below(below, apex)
    assert not _seen_only_below(both, apex)
    assert not _seen_only_below({"signals": []}, apex)
    # Only a key at the apex: signs, nothing shows the envelope sender.
    assert _signs_only(both, apex)
    # A key plus an MX at the apex: a mailbox provider, plain include.
    mailbox = {"signals": [{"source": "MX", "where": apex}, {"source": "DKIM", "where": apex}]}
    assert not _signs_only(mailbox, apex)
    assert not _signs_only(below, apex)
