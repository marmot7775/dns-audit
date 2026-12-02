"""Zone and key builders shared by the DKIM tests.

Not a test module. One mail domain with MX, SPF and an enforcing DMARC
record, so the only thing a test varies is what sits under _domainkey.
"""
import base64

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from conftest import FakeZone

DOMAIN = "t.test"


def rsa_p(bits=2048):
    """The p= value for an RSA key of this size."""
    if bits >= 1024:
        pub = rsa.generate_private_key(public_exponent=65537, key_size=bits).public_key()
    else:
        # cryptography will not generate a key this small; a modulus of the
        # right length is all the size check reads.
        pub = rsa.RSAPublicNumbers(65537, (1 << (bits - 1)) | 1).public_key()
    spki = pub.public_bytes(serialization.Encoding.DER,
                            serialization.PublicFormat.SubjectPublicKeyInfo)
    return base64.b64encode(spki).decode("ascii")


P = rsa_p()
CLEAN = f"v=DKIM1; k=rsa; p={P}"


def records(selectors=None):
    """The base zone as a dict, with {selector: [TXT, ...]} under _domainkey."""
    zone = {
        DOMAIN: {
            "MX": [(10, f"mail.{DOMAIN}")],
            "NS": [f"ns1.{DOMAIN}", f"ns2.{DOMAIN}"],
            "A": ["192.0.2.9"],
            "TXT": ["v=spf1 ip4:192.0.2.1 -all"],
        },
        f"_dmarc.{DOMAIN}": {"TXT": [f"v=DMARC1; p=reject; rua=mailto:d@{DOMAIN}"]},
        f"mail.{DOMAIN}": {"A": ["192.0.2.1"]},
    }
    for selector, txts in (selectors or {}).items():
        zone[f"{selector}._domainkey.{DOMAIN}"] = {
            "TXT": [txts] if isinstance(txts, str) else list(txts)}
    return zone


def zone(selectors=None):
    return FakeZone(records(selectors))


def card(result, name="DKIM"):
    return next(c for c in result["checks"] if c["name"] == name)


def texts(result):
    return [d["text"] for d in card(result)["details"]]


def requirement(result, key="dkim"):
    return next(r for r in result["sender_requirements"]["rows"] if r["key"] == key)


def plan_rows(result, protocol="DKIM"):
    return [i for i in result["security_roadmap"]["items"] if i["protocol"] == protocol]
