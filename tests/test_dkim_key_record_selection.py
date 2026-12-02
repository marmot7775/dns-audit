"""Which TXT string at a selector name is the DKIM key record.

Both lookup paths chose it with a substring test for "p=". RFC 6376 section
3.2 allows whitespace around the equals sign (tag-spec = [FWS] tag-name
[FWS] "=" [FWS] tag-value [FWS]), so a valid "p = <key>" was "no p= tag" for
a named selector and invisible to discovery. And any string containing "p="
was taken for the key: a verification token ending in base64 padding hid
the real key beside it, and a DMARC record at a selector was reported as a
published DKIM key. The record parser chooses now, on both paths.
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from dkim_fixtures import CLEAN, DOMAIN, P, card, rsa_p, texts, zone  # noqa: E402
from dkim_formatter import dkim_key_records  # noqa: E402

SPACED = f"v = DKIM1 ; k = rsa ; p = {P}"
TOKEN = "google-site-verification=abcp="


def test_parser_picks_key_records_only():
    assert dkim_key_records([SPACED]) == [SPACED]
    assert dkim_key_records([TOKEN, CLEAN]) == [CLEAN]
    assert dkim_key_records(["v=DMARC1; p=reject"]) == []
    assert dkim_key_records(["v=spf1 include:p=x.example -all"]) == []
    assert dkim_key_records([f"k=rsa; p={P}"]) == [f"k=rsa; p={P}"]
    # A revoked key is still a key record; the card says it is retired.
    assert dkim_key_records(["v=DKIM1; p="]) == ["v=DKIM1; p="]
    # A wrong DKIM version stays a candidate so the card can name the fault.
    assert dkim_key_records([f"v=DKIM2; p={P}"]) == [f"v=DKIM2; p={P}"]


def test_a_usable_key_sorts_before_a_broken_one():
    broken = f"v=DKIM1; k=rsa; p={P[:40]}"
    assert dkim_key_records([broken, CLEAN]) == [CLEAN, broken]


@pytest.mark.parametrize("selector", ["sel1", None])
def test_whitespace_around_the_equals_sign_is_a_valid_key(audit, selector):
    name = selector or "default"
    result = audit(zone({name: SPACED}), DOMAIN, dkim_selector=selector)
    assert card(result)["status"] == "pass", card(result)["verdict"]
    assert f"{name}: 2048-bit RSA key" in texts(result)


@pytest.mark.parametrize("selector", ["google", None])
def test_a_token_ending_in_padding_does_not_hide_the_key(audit, selector):
    result = audit(zone({"google": [TOKEN, CLEAN]}), DOMAIN, dkim_selector=selector)
    assert card(result)["status"] == "pass", card(result)["verdict"]
    assert any(t.startswith("google: 2048-bit RSA key") for t in texts(result))


def test_a_dmarc_record_at_a_selector_is_not_a_dkim_key(audit):
    result = audit(zone({"sel1": "v=DMARC1; p=reject"}), DOMAIN, dkim_selector="sel1")
    dkim = card(result)
    assert dkim["status"] == "fail"
    assert dkim["verdict"] == "Selector 'sel1' holds a TXT record that is not DKIM"
    assert "DKIM public key published" not in dkim["verdict"]
    assert "live DKIM public key" not in dkim["explanation"]
    # The record has a p= tag, so the sentence cannot say it has none.
    assert "no p= tag" not in dkim["explanation"]


@pytest.mark.parametrize("selector", ["google", None])
def test_two_keys_at_one_selector_warn_on_both_paths(audit, selector):
    other = f"v=DKIM1; k=rsa; p={rsa_p()}"
    result = audit(zone({"google": [CLEAN, other]}), DOMAIN, dkim_selector=selector)
    dkim = card(result)
    assert dkim["status"] == "warn", dkim["verdict"]
    assert any(t.startswith(f"2 TXT records at google._domainkey.{DOMAIN} carry a p= tag")
               for t in texts(result)), texts(result)
