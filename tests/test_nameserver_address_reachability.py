"""A nameserver counts toward redundancy only at an address the internet can reach.

A nameserver whose only addresses are private (RFC 1918), loopback,
link-local or otherwise not routed on the public internet answers nobody
outside its own network, so it is not redundancy and not network diversity.
An IPv6-only nameserver shows its address, and IPv6-only sets get the same
single-network check IPv4 sets get.
"""
import pytest

DOMAIN = "t.test"


def _card(audit, addresses):
    zone = {DOMAIN: {"NS": sorted(addresses)}}
    for host, by_type in addresses.items():
        zone[host] = by_type
    result = audit(zone, DOMAIN, scope="dns_security")
    return next(c for c in result["checks"] if c["name"] == "Nameservers")


def _texts(card, kind=None):
    return [d["text"] for d in card["details"] if kind is None or d["type"] == kind]


@pytest.mark.parametrize("address", [
    "10.0.0.1", "172.16.5.4", "192.168.1.1", "127.0.0.1", "169.254.1.1", "100.64.0.1", "0.0.0.0",
])
def test_a_private_address_nameserver_is_not_redundancy(audit, address):
    card = _card(audit, {
        f"ns1.{DOMAIN}": {"A": ["198.51.100.1"]},
        f"ns2.{DOMAIN}": {"A": [address]},
    })
    assert card["status"] == "fail", card["verdict"]
    assert card["verdict"] == "1 of 2 nameservers reachable"
    good = _texts(card, "good")
    assert not any("minimum redundancy" in t for t in good), good
    assert not any("Network diversity" in t for t in good), good
    assert not any(f"ns2.{DOMAIN} resolves" in t for t in good), good
    errors = " ".join(_texts(card, "error"))
    assert f"ns2.{DOMAIN}" in errors and address in errors
    assert card["fix"]


@pytest.mark.parametrize("address", ["fd00::1", "fe80::1", "::1"])
def test_a_private_ipv6_only_nameserver_is_not_redundancy(audit, address):
    card = _card(audit, {
        f"ns1.{DOMAIN}": {"A": ["198.51.100.1"]},
        f"ns2.{DOMAIN}": {"AAAA": [address]},
    })
    assert card["status"] == "fail"
    assert card["verdict"] == "1 of 2 nameservers reachable"


def test_a_nameserver_with_one_public_address_is_reachable(audit):
    card = _card(audit, {
        f"ns1.{DOMAIN}": {"A": ["198.51.100.1"]},
        f"ns2.{DOMAIN}": {"A": ["10.0.0.1", "203.0.113.9"]},
    })
    assert card["status"] == "pass", _texts(card)
    assert any("Network diversity: 2 distinct /24 networks" in t for t in _texts(card, "good"))


def test_three_nameservers_with_one_private_still_fail_but_keep_two(audit):
    card = _card(audit, {
        f"ns1.{DOMAIN}": {"A": ["198.51.100.1"]},
        f"ns2.{DOMAIN}": {"A": ["203.0.113.1"]},
        f"ns3.{DOMAIN}": {"A": ["192.168.0.3"]},
    })
    assert card["status"] == "fail"
    assert card["verdict"] == "2 of 3 nameservers reachable"
    assert any("Network diversity: 2 distinct /24 networks" in t for t in _texts(card, "good"))


def test_ipv6_only_nameservers_show_their_address(audit):
    card = _card(audit, {
        f"ns1.{DOMAIN}": {"AAAA": ["2001:db8:1::1"]},
        f"ns2.{DOMAIN}": {"AAAA": ["2001:db8:2::1"]},
    })
    texts = _texts(card)
    assert not any("( +" in t for t in texts), texts
    assert f"ns1.{DOMAIN} resolves (2001:db8:1::1)" in texts
    assert card["status"] == "pass", texts
    assert any("2 distinct IPv6 /48 networks" in t for t in _texts(card, "good"))


def test_ipv6_only_nameservers_in_one_network_get_the_diversity_warning(audit):
    card = _card(audit, {
        f"ns1.{DOMAIN}": {"AAAA": ["2001:db8::1"]},
        f"ns2.{DOMAIN}": {"AAAA": ["2001:db8::2"]},
    })
    assert card["status"] == "warn", _texts(card)
    assert any("same" in t and "IPv6" in t for t in _texts(card, "warning"))
    assert f"ns1.{DOMAIN} resolves (2001:db8::1)" in _texts(card)


def test_dual_stack_keeps_the_ipv4_address_and_the_ipv6_count(audit):
    card = _card(audit, {
        f"ns1.{DOMAIN}": {"A": ["198.51.100.1"], "AAAA": ["2001:db8:1::1"]},
        f"ns2.{DOMAIN}": {"A": ["203.0.113.1"]},
    })
    assert card["status"] == "pass"
    assert f"ns1.{DOMAIN} resolves (198.51.100.1 + 1 IPv6)" in _texts(card)
