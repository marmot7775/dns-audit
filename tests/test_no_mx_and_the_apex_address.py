"""No MX records is not the same as "does not receive email".

RFC 5321 section 5.1: with no MX, "the address is treated as if it was
associated with an implicit MX RR, with a preference of 0, pointing to that
host". The MX card said so, while the SPF card and the resilience block on
the same page said the domain "does not receive email". With no A or AAAA
record either there is nowhere to deliver, and the MX card still said
senders fall back to the address record.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from conftest import FakeZone  # noqa: E402

D = "t.test"


def _zone(apex_address=True):
    apex = {"NS": [f"ns1.{D}", f"ns2.{D}"]}
    if apex_address:
        apex["A"] = ["203.0.113.9"]
    return FakeZone({
        D: apex,
        f"ns1.{D}": {"A": ["203.0.113.53"]},
        f"ns2.{D}": {"A": ["198.51.100.53"]},
    })


def _card(result, name):
    return next(c for c in result["checks"] if c["name"] == name)


def _all_text(result):
    """Everything the SPF card and the resilience block say."""
    spf = _card(result, "SPF")
    res = result["resilience"]
    parts = [spf["verdict"], spf["explanation"], spf.get("fix") or ""]
    parts += [d["text"] for d in spf["details"]]
    parts += [res["summary"], res["risk"]]
    parts += [m["note"] for m in res["mechanisms"].values()]
    return " ".join(parts)


def test_apex_address_and_no_mx_is_not_told_it_receives_no_mail(audit):
    result = audit(_zone(), D)

    mx_text = " ".join(d["text"] for d in _card(result, "MX Records")["details"])
    assert "fall back to the domain's A or AAAA record" in mx_text

    text = _all_text(result)
    assert "does not receive" not in text
    assert "send or receive" not in text
    # The no-mail grading itself stands: no MX and no SPF is still amber,
    # with the null SPF offer.
    spf = _card(result, "SPF")
    assert spf["status"] == "warn" and spf["pill_label"] == "No mail"
    assert "v=spf1 -all" in spf["explanation"]
    assert result["resilience"]["level"] == "not_applicable"
    assert "v=spf1 -all" in result["resilience"]["summary"]


def test_no_mx_and_no_address_does_not_promise_a_fallback(audit):
    result = audit(_zone(apex_address=False), D)

    mx_text = " ".join(d["text"] for d in _card(result, "MX Records")["details"])
    assert "mail is still attempted" not in mx_text
    assert "no A or AAAA record" in mx_text
    assert "does not receive" not in _all_text(result)


def test_no_mx_with_an_unread_apex_address_draws_no_conclusion(audit):
    zone = _zone()
    zone.fail(D, "A").fail(D, "AAAA")
    result = audit(zone, D, scope="email_security")

    mx_text = " ".join(d["text"] for d in _card(result, "MX Records")["details"])
    assert "did not complete" in mx_text
    assert "mail is still attempted if that host" not in mx_text
    assert "no A or AAAA record either" not in mx_text
