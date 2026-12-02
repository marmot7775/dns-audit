"""MTA-STS field names and the mode value are case sensitive.

RFC 8461 writes them with the %s prefix (RFC 7405, case-sensitive string):
section 3.1 sts-id = %s"id=", and section 3.2 %s"version", %s"mode",
%s"mx", %s"max_age" and the mode values %s"testing" / %s"enforce" /
%s"none". The check lowercased keys and the mode value before comparing and
graded "mode: Enforce", "Version:" and "ID=" a clean pass, while it failed
V=STSV1 on the same ground.
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import checks_extra  # noqa: E402
from conftest import FakeZone, fake_dns  # noqa: E402

D = "t.test"


def _zone(sts_txt="v=STSv1; id=1"):
    return FakeZone({
        D: {"MX": [(10, f"mail.{D}")], "TXT": ["v=spf1 mx -all"], "A": ["203.0.113.1"],
            "NS": [f"ns1.{D}", f"ns2.{D}"]},
        f"mail.{D}": {"A": ["203.0.113.25"]},
        f"_dmarc.{D}": {"TXT": [f"v=DMARC1; p=reject; rua=mailto:r@{D}"]},
        f"_mta-sts.{D}": {"TXT": [sts_txt]},
        f"_smtp._tls.{D}": {"TXT": [f"v=TLSRPTv1; rua=mailto:t@{D}"]},
        f"mta-sts.{D}": {"A": ["203.0.113.80"]},
        f"ns1.{D}": {"A": ["203.0.113.53"]},
        f"ns2.{D}": {"A": ["198.51.100.53"]},
    })


def _policy(version="version", mode_key="mode", mode="enforce", mx="mx", max_age="max_age"):
    return (f"{version}: STSv1\n{mode_key}: {mode}\n{mx}: mail.{D}\n"
            f"{max_age}: 604800\n")


def _sts(audit, policy, zone=None):
    result = audit(zone or _zone(), D, mta_sts_policy=policy)
    return next(c for c in result["checks"] if c["name"] == "MTA-STS")


def _warnings(card):
    return [d["text"] for d in card["details"] if d["type"] == "warning"]


@pytest.mark.parametrize("value", ["Enforce", "ENFORCE", "Testing"])
def test_mode_value_in_another_case_is_warned(audit, value):
    card = _sts(audit, _policy(mode=value))

    assert card["status"] != "pass", card["verdict"]
    text = " ".join(_warnings(card))
    assert f"'{value}'" in text and f"'{value.lower()}'" in text, card["details"]
    assert "case" in text


@pytest.mark.parametrize("kwargs, written, correct", [
    ({"version": "Version"}, "Version", "version"),
    ({"mode_key": "Mode"}, "Mode", "mode"),
    ({"mx": "MX"}, "MX", "mx"),
    ({"max_age": "Max_Age"}, "Max_Age", "max_age"),
])
def test_field_name_in_another_case_is_warned(audit, kwargs, written, correct):
    card = _sts(audit, _policy(**kwargs))

    assert card["status"] == "warn", card["verdict"]
    text = " ".join(_warnings(card))
    assert f"'{written}'" in text and f"'{correct}'" in text, card["details"]


def test_uppercase_id_tag_in_the_txt_record_is_warned(audit):
    card = _sts(audit, _policy(), zone=_zone("v=STSv1; ID=1"))

    assert card["status"] == "warn", card["verdict"]
    text = " ".join(_warnings(card))
    assert "'ID'" in text and "'id'" in text, card["details"]


def test_exact_case_everywhere_still_passes(audit):
    card = _sts(audit, _policy())

    assert card["status"] == "pass", card["details"]
    assert not _warnings(card)


def test_the_parsed_policy_is_unchanged_by_the_warning():
    """The fields are still read, so the rest of the card can describe them."""
    with fake_dns(_zone()):
        policy, issues = checks_extra._validate_mta_sts_policy(
            _policy(mode_key="Mode", mode="Enforce"), D)

    assert policy["mode"] == "enforce"
    assert policy["mx_patterns"] == [f"mail.{D}"]
    assert [i["severity"] for i in issues].count("warning") == 2
