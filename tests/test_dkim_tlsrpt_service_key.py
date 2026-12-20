"""A DKIM key reserved for TLS reports is not a broken mail key.

RFC 8460 section 3 registers the DKIM service type "tlsrpt" for the key that
signs TLS reports sent by mail. A key record with s=tlsrpt belongs to that
service, so a verifier checking mail ignores it on purpose (RFC 6376 section
3.6.1), and the card must not fail beside a working mail key, nor tell the
operator to set s=email on it.
"""
from dkim_fixtures import CLEAN, P, card, plan_rows, texts, zone

TLSRPT = f"v=DKIM1; k=rsa; s=tlsrpt; p={P}"


def test_a_tlsrpt_key_beside_a_mail_key_leaves_the_card_green(audit):
    result = audit(zone({"google": CLEAN, "selector1": TLSRPT}), "t.test")
    dkim = card(result)
    assert dkim["status"] == "pass", dkim["details"]
    assert "cannot use" not in dkim["verdict"]
    assert not dkim["dkim_excludes_email"]
    assert not any("s=email" in (r.get("title", "") + r.get("action", "") + str(r))
                   for r in plan_rows(result))
    assert any("selector1" in t and "TLS report" in t for t in texts(result))


def test_a_tlsrpt_key_gets_an_info_line_not_an_error(audit):
    result = audit(zone({"google": CLEAN, "selector1": TLSRPT}), "t.test")
    rows = [d for d in card(result)["details"] if "selector1" in d["text"]]
    assert rows
    assert all(d["type"] == "info" for d in rows), rows


def test_a_key_for_email_and_tlsrpt_is_an_ordinary_mail_key(audit):
    both = f"v=DKIM1; k=rsa; s=email:tlsrpt; p={P}"
    result = audit(zone({"sel": both}), "t.test", dkim_selector="sel")
    assert card(result)["status"] == "pass"


def test_a_key_for_some_other_service_still_fails(audit):
    other = f"v=DKIM1; k=rsa; s=other; p={P}"
    result = audit(zone({"google": CLEAN, "selector1": other}), "t.test")
    dkim = card(result)
    assert dkim["status"] == "fail"
    assert dkim["dkim_excludes_email"] == ["selector1"]


def test_a_named_selector_holding_only_a_tlsrpt_key_says_what_it_found(audit):
    result = audit(zone({"sel": TLSRPT}), "t.test", dkim_selector="sel")
    dkim = card(result)
    assert dkim["status"] != "fail"
    assert any("sel" in t and "TLS report" in t for t in texts(result))
