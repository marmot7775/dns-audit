"""What the report says about a null MX domain follows the records it read.

Two shapes got one fixed text, "This domain is configured to not send email.
SPF authorizes no senders and DMARC policy instructs receivers to reject
any message claiming to be from this domain", at level high:

  - null MX and v=spf1 -all with no DMARC record, or p=none. No reject
    policy is published, and the DMARC card on the same page says so.
  - null MX with an SPF record that authorizes a sender, a live DKIM key
    and p=reject. A null MX speaks for receiving only (RFC 7505); this
    domain sends, and its SPF and DKIM cards pass.
"""
import base64
import os
import sys

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from conftest import FakeZone  # noqa: E402

D = "t.test"
OLD_SUMMARY = "DMARC policy instructs receivers to reject"
OLD_RISK = "All email from this domain will be rejected"


def _key():
    pub = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
    spki = pub.public_bytes(serialization.Encoding.DER,
                            serialization.PublicFormat.SubjectPublicKeyInfo)
    return "v=DKIM1; k=rsa; p=" + base64.b64encode(spki).decode("ascii")


KEY = _key()


def _zone(spf="v=spf1 -all", dmarc=None, dkim=False):
    records = {
        D: {"MX": [(0, ".")], "TXT": [spf], "A": ["203.0.113.1"],
            "NS": [f"ns1.{D}", f"ns2.{D}"]},
        f"ns1.{D}": {"A": ["203.0.113.53"]},
        f"ns2.{D}": {"A": ["198.51.100.53"]},
    }
    if dmarc:
        records[f"_dmarc.{D}"] = {"TXT": [dmarc]}
    if dkim:
        records[f"sel1._domainkey.{D}"] = {"TXT": [KEY]}
    return FakeZone(records)


def _card(result, name):
    return next(c for c in result["checks"] if c["name"] == name)


# ---------------------------------------------------------------
# Parked domain: null MX, null SPF
# ---------------------------------------------------------------

def test_parked_domain_with_no_dmarc_claims_no_reject_policy(audit):
    result = audit(_zone(), D)
    res = result["resilience"]

    assert _card(result, "DMARC")["status"] == "fail"
    assert res["mechanisms"]["dmarc"]["status"] == "missing"
    assert res["level"] not in ("high", "moderate"), res
    assert OLD_SUMMARY not in res["summary"]
    assert OLD_RISK not in res["risk"]
    assert not res["risk"].startswith("Low risk")
    assert "no DMARC record" in res["summary"]
    assert "p=reject" in res["risk"]


def test_parked_domain_at_p_none_claims_no_reject_policy(audit):
    result = audit(_zone(dmarc="v=DMARC1; p=none"), D)
    res = result["resilience"]

    assert res["mechanisms"]["dmarc"]["status"] == "none"
    assert res["level"] != "high", res
    assert OLD_SUMMARY not in res["summary"]
    assert OLD_RISK not in res["risk"]
    assert not res["risk"].startswith("Low risk")
    assert "p=none" in res["summary"]


def test_parked_domain_at_quarantine_is_not_told_mail_is_rejected(audit):
    result = audit(_zone(dmarc="v=DMARC1; p=quarantine"), D)
    res = result["resilience"]

    assert res["level"] == "moderate", res
    assert OLD_SUMMARY not in res["summary"]
    assert "p=quarantine" in res["summary"]


def test_parked_domain_at_reject_keeps_high(audit):
    result = audit(_zone(dmarc="v=DMARC1; p=reject"), D)
    res = result["resilience"]

    assert res["level"] == "high"
    assert "reject" in res["summary"]
    assert res["risk"].startswith("Low risk")
    assert result["sender_requirements"] is None
    assert "handles no mail" in result["executive_summary"]["deliverability_summary"]


# ---------------------------------------------------------------
# Send-only domain: null MX, a sending SPF record, DKIM, p=reject
# ---------------------------------------------------------------

@pytest.fixture
def send_only(audit):
    return audit(_zone(spf="v=spf1 ip4:203.0.113.10 -all",
                       dmarc=f"v=DMARC1; p=reject; rua=mailto:d@{D}", dkim=True),
                 D, dkim_selector="sel1")


def test_send_only_domain_is_not_told_it_sends_nothing(send_only):
    result = send_only
    res = result["resilience"]

    assert _card(result, "SPF")["status"] == "pass"
    assert _card(result, "DKIM")["status"] == "pass"
    # The banner flag keeps its meaning (see
    # test_null_spf_and_null_mx_by_direction.py).
    assert result["defensive_dns"] is True

    for text in (res["summary"], res["risk"]):
        assert "not send email" not in text
        assert "authorizes no senders" not in text
        assert OLD_RISK not in text
    # SPF and DKIM both work and DMARC rejects: the ordinary top grade.
    assert res["level"] == "high"
    assert "SPF and DKIM both provide" in res["summary"]


def test_send_only_domain_gets_the_sender_checklist_and_a_real_summary(send_only):
    result = send_only

    assert result["sender_requirements"] is not None
    summary = result["executive_summary"]["deliverability_summary"]
    assert "handles no mail" not in summary
    assert "no inbox placement to report on" not in summary


def test_send_only_domain_is_told_its_mail_may_be_refused(send_only):
    """RFC 7505 section 4.2: a domain used in a return or From address
    SHOULD NOT publish a null MX; "it risks having its mail rejected".
    A note on the card: the null MX itself is published correctly, so the
    card keeps its grade (tests/test_null_mx_card.py)."""
    mx = _card(send_only, "MX Records")
    text = " ".join(d["text"] for d in mx["details"])

    assert mx["status"] == "pass"
    assert mx["pill_label"] == "No mail, by design"
    assert "RFC 7505 section 4.2" in text
    assert "cannot be delivered" in text
    assert mx["record"] == "0 ."


def test_parked_domain_gets_no_such_note(audit):
    mx = _card(audit(_zone(dmarc="v=DMARC1; p=reject"), D), "MX Records")

    assert mx["status"] == "pass"
    assert "4.2" not in " ".join(d["text"] for d in mx["details"])
    assert not any(d["type"] == "warning" for d in mx["details"])
