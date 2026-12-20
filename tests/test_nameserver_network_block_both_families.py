"""Nameserver network diversity counts IPv4 and IPv6 together.

One nameserver reachable only over IPv4 and another only over IPv6, at two
providers, share no network block. The warning keyed on the IPv4 networks
alone, so one IPv4 network meant "all nameservers in the same network block"
even when the other nameserver had no IPv4 address at all.
"""
DOMAIN = "t.test"


def _card(audit, addresses):
    zone = {DOMAIN: {"NS": sorted(addresses)}}
    for host, by_type in addresses.items():
        zone[host] = by_type
    result = audit(zone, DOMAIN, scope="dns_security")
    return next(c for c in result["checks"] if c["name"] == "Nameservers")


def _text(card):
    return " ".join(d["text"] for d in card["details"])


def test_one_ipv4_only_and_one_ipv6_only_server_are_not_one_block(audit):
    card = _card(audit, {
        "ns1.dnsa.example": {"A": ["9.9.9.9"]},
        "ns2.dnsb.example": {"AAAA": ["2606:4700:4700::1111"]},
    })
    assert "same network block" not in _text(card)
    assert "same /24" not in _text(card)


def test_two_servers_in_one_ipv4_block_still_warn(audit):
    card = _card(audit, {
        "ns1.dnsa.example": {"A": ["198.51.100.1"]},
        "ns2.dnsa.example": {"A": ["198.51.100.2"]},
    })
    assert "same network block" in _text(card)


def test_dual_stack_servers_sharing_an_ipv4_block_still_warn(audit):
    card = _card(audit, {
        "ns1.dnsa.example": {"A": ["198.51.100.1"], "AAAA": ["2001:db8:1::1"]},
        "ns2.dnsa.example": {"A": ["198.51.100.2"], "AAAA": ["2001:db8:2::1"]},
    })
    assert "same network block" in _text(card)
