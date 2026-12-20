"""How the DKIM card measures an RSA key, end to end through the audit.

RFC 8301 section 3.2 sets the size rules: verifiers MUST NOT accept RSA keys
under 1024 bits, MUST be able to validate keys of 1024 to 4096 bits, and only
MAY validate larger ones. The size is the modulus's real bit length, not its
byte count times eight: a 1020-bit modulus fills 128 bytes and is still under
the floor. RFC 6376 section 3.6.1 names "an ASN.1 DER-encoded RSAPublicKey"
for k=rsa, and verifiers differ on whether they read that bare form or only
the SubjectPublicKeyInfo wrapper most generators publish.
"""
import base64

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

import dkim_formatter
from dkim_fixtures import card, plan_rows, rsa_p, texts, zone


def _modulus_key(bits, fmt=serialization.PublicFormat.SubjectPublicKeyInfo):
    """A key whose modulus is exactly ``bits`` long. The size check reads
    only the modulus, so no real key pair is needed, which keeps an
    8192-bit case fast."""
    pub = rsa.RSAPublicNumbers(65537, (1 << (bits - 1)) | 1).public_key()
    return base64.b64encode(
        pub.public_bytes(serialization.Encoding.DER, fmt)).decode("ascii")


def _record(p):
    return f"v=DKIM1; k=rsa; p={p}"


# ------------------------------------------------------------------
# The modulus is measured in bits
# ------------------------------------------------------------------

def test_a_1020_bit_key_is_measured_as_1020_bits():
    analysis = dkim_formatter.analyze_dkim_key_strength(_record(rsa_p(1020)))
    assert analysis["key_bits"] == 1020


def test_a_2047_bit_key_is_measured_as_2047_bits():
    analysis = dkim_formatter.analyze_dkim_key_strength(_record(_modulus_key(2047)))
    assert analysis["key_bits"] == 2047


def test_a_key_just_under_1024_bits_fails_the_card(audit):
    result = audit(zone({"sel": _record(rsa_p(1020))}), "t.test", dkim_selector="sel")
    dkim = card(result)
    assert dkim["status"] == "fail"
    assert any("1020-bit" in t for t in texts(result))
    assert not any("upgrade recommended" in t for t in texts(result))
    assert not dkim_formatter.dkim_key_usable(_record(rsa_p(1020)))


# ------------------------------------------------------------------
# Keys above 4096 bits
# ------------------------------------------------------------------

def test_an_8192_bit_key_warns_that_some_receivers_cannot_verify_it(audit):
    result = audit(zone({"sel": _record(_modulus_key(8192))}), "t.test", dkim_selector="sel")
    dkim = card(result)
    assert dkim["status"] == "warn"
    assert any("8192-bit" in t and "4096" in t for t in texts(result))
    assert "4096" in (dkim["fix"] or "")


def test_a_4096_bit_key_still_passes(audit):
    result = audit(zone({"sel": _record(_modulus_key(4096))}), "t.test", dkim_selector="sel")
    assert card(result)["status"] == "pass"


# ------------------------------------------------------------------
# RSAPublicKey (PKCS#1) form
# ------------------------------------------------------------------

def test_a_pkcs1_key_is_measured_rather_than_called_undecodable():
    p = _modulus_key(2048, serialization.PublicFormat.PKCS1)
    analysis = dkim_formatter.analyze_dkim_key_strength(_record(p))
    assert analysis["status"] != "invalid"
    assert analysis["key_bits"] == 2048
    assert analysis["key_format"] == "pkcs1"


def test_a_pkcs1_key_warns_and_suggests_the_spki_form(audit):
    real = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
    p = base64.b64encode(real.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.PKCS1)).decode("ascii")
    result = audit(zone({"sel": _record(p)}), "t.test", dkim_selector="sel")
    dkim = card(result)
    assert dkim["status"] == "warn"
    assert not any("Could not decode" in t for t in texts(result))
    assert any("SubjectPublicKeyInfo" in t for t in texts(result))
    assert "SubjectPublicKeyInfo" in (dkim["fix"] or "")
    # Verifiers that read the bare form (dkimpy does) accept it, so it is
    # still a working key everywhere else in the report.
    assert dkim_formatter.dkim_key_usable(_record(p))
    assert not [r for r in plan_rows(result) if r.get("priority") == "critical"]


def test_a_truncated_pkcs1_key_is_still_undecodable():
    p = _modulus_key(2048, serialization.PublicFormat.PKCS1)[:80]
    analysis = dkim_formatter.analyze_dkim_key_strength(_record(p))
    assert analysis["status"] == "invalid"
    assert analysis["reason"] == "undecodable"
