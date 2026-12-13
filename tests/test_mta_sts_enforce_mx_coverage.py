"""An enforce policy that matches none of the domain's MX hosts stops mail.

RFC 8461 section 5: in enforce mode "Sending MTAs MUST NOT deliver the
message to hosts that fail MX matching or certificate validation". A policy
whose mx lines name none of the real MX hosts (the usual cause is an MX
migration with a stale policy file) was graded amber under the verdict
"Enforced", with a low priority plan row and "No urgent problems".

A card that fails for a defect that makes the record or the policy invalid
also kept the verdict "Enforced: senders that support MTA-STS must use
encryption", for a policy no validating sender applies.
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from conftest import FakeZone  # noqa: E402

D = "t.test"
ENFORCED = "Enforced: senders that support MTA-STS must use encryption"


def _policy(mode="enforce", mx=(f"mail.{D}",), version="STSv1", max_age="604800"):
    lines = [f"version: {version}", f"mode: {mode}"]
    lines += [f"mx: {m}" for m in mx]
    lines.append(f"max_age: {max_age}")
    return "\n".join(lines) + "\n"


def _zone(mx=((10, f"mail.{D}"),), sts_txt=("v=STSv1; id=1",)):
    records = {
        D: {"MX": list(mx), "TXT": ["v=spf1 mx -all"], "A": ["203.0.113.1"],
            "NS": [f"ns1.{D}", f"ns2.{D}"]},
        f"_dmarc.{D}": {"TXT": [f"v=DMARC1; p=reject; rua=mailto:r@{D}"]},
        f"_mta-sts.{D}": {"TXT": list(sts_txt)},
        f"_smtp._tls.{D}": {"TXT": [f"v=TLSRPTv1; rua=mailto:t@{D}"]},
        f"mta-sts.{D}": {"A": ["203.0.113.80"]},
        f"ns1.{D}": {"A": ["203.0.113.53"]},
        f"ns2.{D}": {"A": ["198.51.100.53"]},
    }
    for _, host in mx:
        records[host] = {"A": ["203.0.113.25"]}
    return FakeZone(records)


def _sts(result):
    return next(c for c in result["checks"] if c["name"] == "MTA-STS")


def _rows(result):
    return [r for r in result["security_roadmap"]["items"] if r["protocol"] == "MTA-STS"]


# ---------------------------------------------------------------
# Enforce, and no MX host is covered
# ---------------------------------------------------------------

def test_enforce_policy_covering_no_mx_host_is_red_and_urgent(audit):
    result = audit(_zone(), D, mta_sts_policy=_policy(mx=("old-provider.example.net",)))
    card = _sts(result)

    assert card["status"] == "fail", card["verdict"]
    assert card["verdict"] != ENFORCED
    assert "none of" in card["verdict"]
    errors = [d["text"] for d in card["details"] if d["type"] == "error"]
    assert any(f"mail.{D}" in t and "not deliver" in t for t in errors), card["details"]

    rows = _rows(result)
    assert rows and rows[0]["priority"] == "high", rows
    summary = result["executive_summary"]
    assert not summary["biggest_risk"].startswith("No urgent problems")
    assert any(i["protocol"] == "MTA-STS" for i in summary["do_first"])


def test_enforce_policy_covering_one_of_two_hosts_is_amber_and_ranked(audit):
    zone = _zone(mx=((10, f"mail.{D}"), (20, f"backup.{D}")))
    result = audit(zone, D, mta_sts_policy=_policy(mx=(f"mail.{D}",)))
    card = _sts(result)

    assert card["status"] == "warn", card["verdict"]
    warnings = [d["text"] for d in card["details"] if d["type"] == "warning"]
    assert any(f"backup.{D}" in t for t in warnings), card["details"]
    rows = _rows(result)
    # Above the optional and low rows: mail to that host is refused today.
    assert rows and rows[0]["priority"] == "medium", rows


def test_testing_policy_covering_no_mx_host_stays_amber(audit):
    """Section 5: in testing mode the message is delivered anyway."""
    result = audit(_zone(), D,
                   mta_sts_policy=_policy(mode="testing", mx=("old-provider.example.net",)))
    card = _sts(result)

    assert card["status"] == "warn", card["verdict"]
    assert card["verdict"] == "Monitoring TLS, not yet enforcing"
    assert not [d for d in card["details"] if d["type"] == "error"]


def test_wildcard_line_that_covers_the_host_passes(audit):
    result = audit(_zone(), D, mta_sts_policy=_policy(mx=(f"*.{D}",)))
    card = _sts(result)

    assert card["status"] == "pass", card["details"]
    assert card["verdict"] == ENFORCED


# ---------------------------------------------------------------
# A fail card whose defect voids the policy claims no enforcement
# ---------------------------------------------------------------

@pytest.mark.parametrize("zone_kwargs, policy_kwargs", [
    ({"sts_txt": ("v=STSv1; id=1", "v=STSv1; id=2")}, {}),
    ({}, {"version": "stsv1"}),
    ({}, {"max_age": "99999999"}),
    ({"sts_txt": ("v=STSv1;",)}, {}),
])
def test_invalid_record_or_policy_is_not_called_enforced(audit, zone_kwargs, policy_kwargs):
    result = audit(_zone(**zone_kwargs), D, mta_sts_policy=_policy(**policy_kwargs))
    card = _sts(result)

    assert card["status"] == "fail", card["verdict"]
    assert card["verdict"] != ENFORCED
    assert "Enforced" not in card["verdict"]
    assert "are required to use authenticated TLS" not in card["explanation"]
    assert "enforce" in card["explanation"]
