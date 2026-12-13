"""What the MX card says about each MX host's addresses and name.

An MX host that has an address is not the same as one a sender can reach.
The card checked only that A or AAAA records existed, so `MX 10 localhost`
and hosts on 127.0.0.1 or 10.0.0.5 were green "(resolves)" with "failover
redundancy". The card also read one host listed twice as two hosts, an IP
literal as a host that fails to resolve, a host whose address lookup timed
out as dangling, and an MX target that is a CNAME (RFC 2181 section 10.3,
RFC 5321 section 5.1) as fine.
"""
import os
import sys

import dns.name
import dns.resolver
import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from conftest import FakeZone  # noqa: E402

D = "t.test"


def _zone(mx, hosts, cls=FakeZone):
    records = {
        D: {"MX": mx, "TXT": ["v=spf1 mx -all"], "A": ["203.0.113.1"],
            "NS": [f"ns1.{D}", f"ns2.{D}"]},
        f"_dmarc.{D}": {"TXT": [f"v=DMARC1; p=reject; rua=mailto:r@{D}"]},
        f"ns1.{D}": {"A": ["203.0.113.53"]},
        f"ns2.{D}": {"A": ["198.51.100.53"]},
    }
    for name, by_type in hosts.items():
        records[name] = by_type
    return cls(records)


def _mx(audit, zone):
    result = audit(zone, D, scope="email_security")
    return next(c for c in result["checks"] if c["name"] == "MX Records")


def _texts(card, kind=None):
    return [d["text"] for d in card["details"] if kind is None or d["type"] == kind]


def _joined(card):
    return " | ".join(_texts(card))


# ---------------------------------------------------------------
# Addresses no sender can reach
# ---------------------------------------------------------------

@pytest.mark.parametrize("mx, hosts", [
    ([(10, "localhost")], {"localhost": {"A": ["127.0.0.1"]}}),
    ([(10, f"mail.{D}"), (20, f"mail2.{D}")],
     {f"mail.{D}": {"A": ["127.0.0.1"]}, f"mail2.{D}": {"A": ["127.0.0.2"]}}),
    ([(10, f"mail.{D}"), (20, f"mail2.{D}")],
     {f"mail.{D}": {"A": ["10.0.0.5"]}, f"mail2.{D}": {"A": ["192.168.1.9"]}}),
    ([(10, f"mail.{D}")], {f"mail.{D}": {"AAAA": ["fe80::1"]}}),
    ([(10, f"mail.{D}")], {f"mail.{D}": {"A": ["0.0.0.0"], "AAAA": ["::1"]}}),
])
def test_mx_hosts_on_only_private_or_loopback_addresses_fail(audit, mx, hosts):
    card = _mx(audit, _zone(mx, hosts))

    assert card["status"] == "fail", card["verdict"]
    assert not any("(resolves)" in t for t in _texts(card)), _joined(card)
    assert "failover redundancy" not in _joined(card)
    assert "for redundancy" not in card["explanation"]
    assert any("cannot reach" in t for t in _texts(card, "error")), _joined(card)
    # The advice is about the address, not about adding a second host.
    assert "failover" not in (card.get("fix") or "")


def test_a_mix_of_public_and_private_addresses_is_amber_and_names_them(audit):
    card = _mx(audit, _zone(
        [(10, f"mail.{D}"), (20, f"mail2.{D}")],
        {f"mail.{D}": {"A": ["203.0.113.20", "10.0.0.5"]},
         f"mail2.{D}": {"A": ["203.0.113.21"]}}))

    assert card["status"] == "warn", card["verdict"]
    assert any("10.0.0.5" in t for t in _texts(card, "warning")), _joined(card)
    assert "203.0.113.20" not in " ".join(_texts(card, "warning"))


def test_public_addresses_are_untouched(audit):
    card = _mx(audit, _zone(
        [(10, f"mail.{D}"), (20, f"mail2.{D}")],
        {f"mail.{D}": {"A": ["203.0.113.20"]},
         f"mail2.{D}": {"A": ["203.0.113.21"], "AAAA": ["2001:db8::25"]}}))

    assert card["status"] == "pass"
    assert _texts(card, "good") == [
        f"Priority 10: mail.{D} (resolves)",
        f"Priority 20: mail2.{D} (resolves)",
        "Multiple MX hosts provide failover redundancy",
    ]


# ---------------------------------------------------------------
# Redundancy counts servers, not records
# ---------------------------------------------------------------

def test_one_host_listed_twice_is_a_single_mx_host(audit):
    twice = _mx(audit, _zone([(10, f"mail.{D}"), (20, f"mail.{D}")],
                             {f"mail.{D}": {"A": ["203.0.113.20"]}}))
    once = _mx(audit, _zone([(10, f"mail.{D}")],
                            {f"mail.{D}": {"A": ["203.0.113.20"]}}))

    assert once["status"] == "warn" and once["verdict"] == "Single MX host"
    assert twice["status"] == "warn"
    assert twice["verdict"] == "Single MX host"
    assert "redundancy" not in twice["explanation"].replace("no redundancy", "")
    assert "failover redundancy" not in _joined(twice)
    assert "2 MX records" in twice["explanation"]


def test_two_names_on_one_address_are_not_redundant(audit):
    card = _mx(audit, _zone(
        [(10, f"mail.{D}"), (20, f"mail2.{D}")],
        {f"mail.{D}": {"A": ["203.0.113.20"]},
         f"mail2.{D}": {"A": ["203.0.113.20"]}}))

    assert card["status"] == "warn", card["verdict"]
    assert "failover redundancy" not in _joined(card)
    assert any("203.0.113.20" in t and "one address" in t
               for t in _texts(card, "warning")), _joined(card)


# ---------------------------------------------------------------
# An IP literal is not a dangling host
# ---------------------------------------------------------------

def test_ip_literal_mx_is_not_called_dangling(audit):
    card = _mx(audit, _zone([(10, "192.0.2.1")], {}))

    assert card["status"] == "fail"
    assert "does not resolve" not in _joined(card)
    assert "dangling" not in _joined(card)
    assert any("hostnames, not IPs" in t for t in _texts(card, "error")), _joined(card)
    # One finding, not the IP rule plus "no redundancy" for a record that
    # is not a host at all.
    assert "failover" not in (card.get("fix") or "")


# ---------------------------------------------------------------
# An address lookup that did not complete
# ---------------------------------------------------------------

def test_mx_host_whose_address_lookup_failed_is_not_dangling(audit):
    zone = _zone([(10, f"mail.{D}"), (20, f"mail2.{D}")],
                 {f"mail.{D}": {"A": ["203.0.113.20"]},
                  f"mail2.{D}": {"A": ["203.0.113.21"]}})
    zone.fail(f"mail2.{D}", "A").fail(f"mail2.{D}", "AAAA")
    card = _mx(audit, zone)

    assert "does not resolve" not in _joined(card)
    assert "dangling" not in _joined(card)
    assert not _texts(card, "error"), _joined(card)
    assert card["status"] != "fail"
    assert any(f"mail2.{D}" in t and "did not complete" in t
               for t in _texts(card, "info")), _joined(card)


# ---------------------------------------------------------------
# An MX target that is a CNAME
# ---------------------------------------------------------------

class _AliasZone(FakeZone):
    """Follows a CNAME on an address query the way a resolver does: the
    answer holds the target's addresses and names the target as canonical."""

    def resolve(self, name, rdtype="A", *args, **kwargs):
        key = self._key(name, rdtype)
        alias = self._records.get((key[0], "CNAME"))
        if key[1] in ("A", "AAAA") and alias:
            answer = super().resolve(alias[0], rdtype, *args, **kwargs)
            answer.canonical_name = dns.name.from_text(alias[0])
            return answer
        answer = super().resolve(name, rdtype, *args, **kwargs)
        answer.canonical_name = dns.name.from_text(key[0])
        return answer


def test_mx_target_that_is_a_cname_is_amber_and_names_the_alias(audit):
    card = _mx(audit, _zone(
        [(10, f"mx.{D}"), (20, f"mail.{D}")],
        {f"mx.{D}": {"CNAME": [f"real.{D}"]},
         f"real.{D}": {"A": ["203.0.113.20"]},
         f"mail.{D}": {"A": ["203.0.113.21"]}},
        cls=_AliasZone))

    assert card["status"] == "warn", card["verdict"]
    warnings = " ".join(_texts(card, "warning"))
    assert f"mx.{D}" in warnings and f"real.{D}" in warnings, _joined(card)
    assert "RFC 2181" in warnings
    # The host that is not an alias keeps its ordinary row.
    assert f"Priority 20: mail.{D} (resolves)" in _texts(card, "good")
    assert f"real.{D}" in (card.get("fix") or "")


def test_canonical_name_equal_to_the_host_is_not_an_alias(audit):
    card = _mx(audit, _zone(
        [(10, f"MX.{D}"), (20, f"mail.{D}")],
        {f"mx.{D}": {"A": ["203.0.113.20"]},
         f"mail.{D}": {"A": ["203.0.113.21"]}},
        cls=_AliasZone))

    assert card["status"] == "pass", _joined(card)


def test_a_dangling_host_is_still_dangling(audit):
    card = _mx(audit, _zone([(10, f"mail.{D}"), (20, f"gone.{D}")],
                            {f"mail.{D}": {"A": ["203.0.113.20"]}}))

    assert card["status"] == "fail"
    assert f"Priority 20: gone.{D} does not resolve (dangling MX)" in _texts(card, "error")
    assert "failover redundancy" not in _joined(card)


def test_unreachable_lookup_error_class_is_not_an_answer():
    """The harness default failure is the SERVFAIL shape, not an answer."""
    assert not issubclass(dns.resolver.NoNameservers,
                          (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer))
