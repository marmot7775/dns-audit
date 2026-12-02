"""A p= value with characters base64 does not have is not a healthy key.

RFC 6376 section 3.6.1 defines p= as a base64string (section 2.10: letters,
digits, "+" and "/", folding whitespace, up to two "=" of padding). Section
6.1.2 step 5: a key record that does not adhere to the format MUST be
ignored (PERMFAIL, key syntax error). base64.b64decode drops characters
outside the alphabet unless told to validate, so a record published with its
quotation marks as data, and a key with junk in the middle, both got a green
"2048-bit RSA key".
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from dkim_fixtures import CLEAN, DOMAIN, P, card, requirement, texts, zone  # noqa: E402
from dkim_formatter import analyze_dkim_key_strength  # noqa: E402

QUOTED = f'"{CLEAN}"'
JUNK = f"v=DKIM1; k=rsa; p={P[:40]}!*!{P[40:]}"


def test_analyzer_reports_the_two_faults():
    quoted = analyze_dkim_key_strength(QUOTED)
    assert (quoted["status"], quoted["reason"]) == ("invalid", "malformed")
    assert "quotation marks" in quoted["warning"]
    junk = analyze_dkim_key_strength(JUNK)
    assert (junk["status"], junk["reason"]) == ("invalid", "malformed")
    assert "characters a DKIM key cannot contain (! *)" in junk["warning"]
    # An "=" in the middle of the key is not padding.
    inner = analyze_dkim_key_strength(f"v=DKIM1; k=rsa; p={P[:40]}={P[40:]}")
    assert inner["reason"] == "malformed"


def test_folded_and_padded_keys_still_decode():
    folded = f"v=DKIM1; k=rsa; p={P[:60]} {P[60:120]}\t{P[120:]}"
    assert analyze_dkim_key_strength(folded)["status"] == "strong"
    assert analyze_dkim_key_strength(CLEAN)["key_bits"] == 2048
    ed = "v=DKIM1; k=ed25519; p=AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
    assert analyze_dkim_key_strength(ed)["status"] == "strong"


def test_quotation_marks_published_as_data_fail_the_card(audit):
    result = audit(zone({"sel1": QUOTED}), DOMAIN, dkim_selector="sel1")
    dkim = card(result)
    assert dkim["status"] == "fail"
    line = next(t for t in texts(result) if t.startswith("sel1:"))
    assert "quotation marks as part of its value" in line
    assert "Remove the quotation marks" in line
    assert "2048-bit RSA key" not in " ".join(texts(result))
    assert requirement(result)["status"] == "not_met"


def test_junk_inside_the_key_fails_the_card(audit):
    result = audit(zone({"sel1": JUNK}), DOMAIN, dkim_selector="sel1")
    dkim = card(result)
    assert dkim["status"] == "fail"
    line = next(t for t in texts(result) if t.startswith("sel1:"))
    assert "characters a DKIM key cannot contain" in line
    assert "2048-bit RSA key" not in " ".join(texts(result))
    assert result["resilience"]["mechanisms"]["dkim"]["status"] == "broken"
