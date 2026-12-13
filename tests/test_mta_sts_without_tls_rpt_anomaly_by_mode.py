"""The "MTA-STS without TLS-RPT" anomaly follows the policy mode.

It keyed on the _mta-sts TXT record alone and said "MTA-STS enforces TLS
... delivery fails" for a policy in mode none (RFC 8461 section 5: the
domain is treated as having no policy) and in mode testing (the message is
delivered anyway), beside cards that said "Turned off" and "Monitoring TLS,
not yet enforcing".
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from anomaly_detector import detect_anomalies  # noqa: E402
from conftest import FakeZone  # noqa: E402

D = "t.test"
TITLE_PREFIX = "MTA-STS"


def _zone(tls_rpt=False):
    records = {
        D: {"MX": [(10, f"mail.{D}")], "TXT": ["v=spf1 mx -all"], "A": ["203.0.113.1"],
            "NS": [f"ns1.{D}", f"ns2.{D}"]},
        f"mail.{D}": {"A": ["203.0.113.25"]},
        f"_dmarc.{D}": {"TXT": [f"v=DMARC1; p=reject; rua=mailto:r@{D}"]},
        f"_mta-sts.{D}": {"TXT": ["v=STSv1; id=1"]},
        f"mta-sts.{D}": {"A": ["203.0.113.80"]},
        f"ns1.{D}": {"A": ["203.0.113.53"]},
        f"ns2.{D}": {"A": ["198.51.100.53"]},
    }
    if tls_rpt:
        records[f"_smtp._tls.{D}"] = {"TXT": [f"v=TLSRPTv1; rua=mailto:t@{D}"]}
    return FakeZone(records)


def _policy(mode):
    mx = "" if mode == "none" else f"mx: mail.{D}\n"
    return f"version: STSv1\nmode: {mode}\n{mx}max_age: 604800\n"


def _anomaly(result):
    found = [a for a in result["anomalies"] if a["title"].startswith(TITLE_PREFIX)]
    assert len(found) <= 1, found
    return found[0] if found else None


def test_mode_none_raises_no_anomaly(audit):
    result = audit(_zone(), D, mta_sts_policy=_policy("none"))
    card = next(c for c in result["checks"] if c["name"] == "MTA-STS")

    assert card["pill_label"] == "Turned off"
    assert _anomaly(result) is None


def test_mode_testing_says_testing_without_reports_is_blind(audit):
    result = audit(_zone(), D, mta_sts_policy=_policy("testing"))
    anomaly = _anomaly(result)

    assert anomaly is not None
    assert "enforces TLS" not in anomaly["description"]
    assert "delivery fails" not in anomaly["description"]
    assert "testing" in anomaly["description"]
    assert "delivered anyway" in anomaly["description"]
    assert "testing" in anomaly["title"]


def test_mode_enforce_keeps_the_enforcing_text(audit):
    result = audit(_zone(), D, mta_sts_policy=_policy("enforce"))
    anomaly = _anomaly(result)

    assert anomaly is not None
    assert anomaly["title"] == "MTA-STS configured without TLS-RPT"
    assert "enforces TLS" in anomaly["description"]


def test_with_tls_rpt_published_there_is_no_anomaly(audit):
    result = audit(_zone(tls_rpt=True), D, mta_sts_policy=_policy("testing"))

    assert _anomaly(result) is None


def test_a_policy_that_could_not_be_read_claims_no_enforcement():
    """A TXT record with no readable policy file: no mode is known, so
    nothing is said about what the policy does."""
    raw = {
        "mta_sts": {"txt_record": "v=STSv1; id=1", "policy_mode": None, "status": "error"},
        "tls_rpt": {"record": None, "status": "warning"},
        "dmarc": {}, "spf": {}, "dkim": {}, "mx": {}, "bimi": {},
    }
    found = [a for a in detect_anomalies(raw, True, False)
             if a["title"].startswith(TITLE_PREFIX)]

    assert found == []
