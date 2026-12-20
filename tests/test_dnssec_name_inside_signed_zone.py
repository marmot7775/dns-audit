"""DNSSEC on a name inside a signed zone is the zone's DNSSEC.

DNSKEY exists only at a zone apex (RFC 4035 section 2.1), so a subdomain
that is not one has no DNSKEY of its own however well its zone is signed.
The check finds the enclosing zone with an SOA lookup, the way the
Nameservers card already tells a zone apex from a name inside one, and
grades that zone, naming it. Before, shop.t.test was told "No DNSKEY records
found, Enable DNSSEC", and the DANE card said DNSSEC was not enabled.
"""
import dns.resolver

from conftest import FakeZone

APEX = "t.test"
SUB = f"shop.{APEX}"


def _zone():
    zone = FakeZone({
        APEX: {"SOA": ["ns1.t.test."], "DNSKEY": [13], "NS": [f"ns1.{APEX}"],
               "MX": [(10, f"mail.{APEX}")], "A": ["192.0.2.10"]},
        SUB: {"MX": [(10, f"mail.{APEX}")], "TXT": ["v=spf1 mx -all"]},
        f"mail.{APEX}": {"A": ["192.0.2.25"]},
        f"_25._tcp.mail.{APEX}": {"TLSA": [(3, 1, 1, "ab" * 32)]},
    }, ad_flag=True)
    # A name that exists answers a DNSKEY query with no data.
    zone.fail(SUB, "DNSKEY", dns.resolver.NoAnswer())
    return zone


def _card(result, name):
    return next(c for c in result["checks"] if c["name"] == name)


def _text(card):
    return " ".join([card.get("verdict") or "", card.get("explanation") or "",
                     card.get("fix") or ""] + [d["text"] for d in card["details"]])


def test_the_enclosing_zone_is_graded_and_named(audit):
    result = audit(_zone(), SUB)
    card = _card(result, "DNSSEC")
    assert card["status"] != "absent", card["verdict"]
    text = _text(card)
    assert "Enable DNSSEC" not in text
    assert "No DNSKEY records found" not in text
    assert APEX in text and "zone apex" in text


def test_dane_does_not_say_dnssec_is_off(audit):
    result = audit(_zone(), SUB)
    assert "DNSSEC is not enabled" not in _text(_card(result, "DANE"))
    assert "not DNSSEC-signed" not in _text(_card(result, "DANE"))


def test_an_unsigned_apex_is_still_reported_unsigned(audit):
    zone = FakeZone({
        APEX: {"SOA": ["ns1.t.test."], "NS": [f"ns1.{APEX}"],
               "MX": [(10, f"mail.{APEX}")], "A": ["192.0.2.10"]},
        f"mail.{APEX}": {"A": ["192.0.2.25"]},
    })
    zone.fail(APEX, "DNSKEY", dns.resolver.NoAnswer())
    card = _card(audit(zone, APEX), "DNSSEC")
    assert card["status"] == "absent"
    assert "zone apex" not in _text(card)
