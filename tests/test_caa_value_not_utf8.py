"""A CAA value with a byte that is not UTF-8 is graded, not a crash.

RFC 8659 section 4.1 makes the value a string of octets, and dnspython
builds exactly this rdata from "\\255" in zone text. A strict decode raised
and turned the card into "Error / Not checked", which anyone could do to
their own CAA card. The value is decoded with replacement characters, and an
iodef URL that carries one is malformed.
"""
from conftest import FakeZone

D = "t.test"


def _caa_card(audit, value, tag="iodef"):
    zone = FakeZone({
        D: {"A": ["192.0.2.10"], "NS": [f"ns1.{D}"],
            "CAA": [(0, "issue", "letsencrypt.org"), (0, tag, value)]},
    })
    result = audit(zone, D, scope="dns_security")
    return next(c for c in result["checks"] if c["name"] == "CAA")


def test_a_non_utf8_iodef_value_is_graded_malformed(audit):
    card = _caa_card(audit, b"mailto:s\xffc@t.test")
    assert card["status"] not in ("unavailable",), card["verdict"]
    assert card["status"] == "warn", card["verdict"]
    text = " ".join(d["text"] for d in card["details"])
    assert "iodef" in text


def test_a_non_utf8_issue_value_is_graded(audit):
    card = _caa_card(audit, b"letsencr\xffpt.org", tag="issue")
    assert card["status"] != "unavailable", card["verdict"]
