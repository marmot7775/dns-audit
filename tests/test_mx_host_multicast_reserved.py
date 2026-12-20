"""An MX host at a multicast, broadcast or reserved address is unreachable.

No sender can deliver to 224.0.0.0/4 (multicast), 240.0.0.0/4 (reserved,
which holds 255.255.255.255, the limited broadcast address) or ff00::/8
(IPv6 multicast), the same as the loopback and private cases.
"""
import pytest

from test_mx_host_addresses import D, _joined, _mx, _texts, _zone


@pytest.mark.parametrize("hosts", [
    {f"mail.{D}": {"A": ["224.0.0.1"]}},
    {f"mail.{D}": {"A": ["255.255.255.255"]}},
    {f"mail.{D}": {"A": ["240.0.0.1"]}},
    {f"mail.{D}": {"AAAA": ["ff02::1"]}},
])
def test_an_mx_host_at_a_multicast_or_reserved_address_fails(audit, hosts):
    card = _mx(audit, _zone([(10, f"mail.{D}")], hosts))
    assert card["status"] == "fail", card["verdict"]
    assert not any("(resolves)" in t for t in _texts(card)), _joined(card)
    assert any("cannot reach" in t for t in _texts(card, "error")), _joined(card)
