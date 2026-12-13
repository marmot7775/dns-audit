"""The "raise sp" row sits at the tier of the card it belongs to.

A subdomain that inherits sp=quarantine from a p=reject parent passes
(quarantine passes at an apex too, with a low "progress to reject" row).
The row for it was always high, so the summary read "1 IMPORTANT" above a
tally with no card to fix. At the parent the same record grades warn (sp
weaker than p) and the row stays high.
"""
import dns.resolver

from conftest import FakeZone

PARENT = "parent.test"
SUB = f"shop.{PARENT}"
RECORD = f"v=DMARC1; p=reject; sp=quarantine; rua=mailto:d@{PARENT}"


def _zone(record=RECORD):
    zone = FakeZone({
        PARENT: {"MX": [(10, f"mail.{PARENT}")], "NS": [f"ns1.{PARENT}", f"ns2.{PARENT}"],
                 "TXT": ["v=spf1 ip4:192.0.2.1 -all"]},
        f"mail.{PARENT}": {"A": ["192.0.2.1"]},
        f"_dmarc.{PARENT}": {"TXT": [record]},
        SUB: {"MX": [(10, f"mail.{PARENT}")], "TXT": ["v=spf1 ip4:192.0.2.1 -all"],
              "A": ["192.0.2.1"]},
    })
    zone.fail(SUB, "SOA", dns.resolver.NoAnswer())
    return zone


def _card(result):
    return next(c for c in result["checks"] if c["name"] == "DMARC")


def _sp_row(result):
    return next(i for i in result["security_roadmap"]["items"]
                if i["protocol"] == "DMARC" and i["action"].startswith("Raise the subdomain policy"))


def test_no_high_row_under_a_passing_inherited_card(audit):
    for scope in ("deliverability", "complete"):
        result = audit(_zone(), SUB, scope=scope)
        assert _card(result)["status"] == "pass"
        row = _sp_row(result)
        assert row["priority"] == "low", scope
        assert not [i for i in result["security_roadmap"]["items"]
                    if i["protocol"] == "DMARC" and i["priority"] in ("critical", "high")]


def test_parent_card_warns_and_keeps_the_high_row(audit):
    result = audit(_zone(), PARENT)
    assert _card(result)["status"] == "warn"
    assert _sp_row(result)["priority"] == "high"


def test_inherited_sp_none_is_a_warn_card_with_a_high_row(audit):
    result = audit(_zone(f"v=DMARC1; p=reject; sp=none; rua=mailto:d@{PARENT}"), SUB)
    assert _card(result)["status"] == "warn"
    assert _sp_row(result)["priority"] == "high"
