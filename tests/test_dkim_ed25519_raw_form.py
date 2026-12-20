"""An Ed25519 DKIM key has to be published as the raw 32-byte key.

RFC 8463 section 4.2: p= is the base64 of the raw Ed25519 public key, 44
base64 characters. Some generators publish the DER SubjectPublicKeyInfo
wrapper instead, and verifiers such as dkimpy hand p= straight to an Ed25519
library that accepts exactly 32 bytes, so they reject that key. The card
fails it and gives the raw form to publish, which is the last 32 bytes of the
wrapper.
"""
import base64

import dkim_formatter
from dkim_fixtures import card, texts, zone

SPKI = "MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE="
RAW = base64.b64encode(base64.b64decode(SPKI)[12:]).decode("ascii")


def test_the_spki_form_is_not_a_usable_key():
    record = f"v=DKIM1; k=ed25519; p={SPKI}"
    analysis = dkim_formatter.analyze_dkim_key_strength(record)
    assert analysis["status"] == "invalid"
    assert not dkim_formatter.dkim_key_usable(record)


def test_the_spki_form_fails_the_card_and_names_the_raw_key(audit):
    result = audit(zone({"sel": f"v=DKIM1; k=ed25519; p={SPKI}"}), "t.test",
                   dkim_selector="sel")
    dkim = card(result)
    assert dkim["status"] == "fail"
    assert any(RAW in t for t in texts(result))
    assert RAW in (dkim["fix"] or "")


def test_the_raw_form_passes(audit):
    result = audit(zone({"sel": f"v=DKIM1; k=ed25519; p={RAW}"}), "t.test",
                   dkim_selector="sel")
    assert card(result)["status"] == "pass"
    assert any("256-bit Ed25519" in t for t in texts(result))
