"""An MTA-STS policy fetch that did not complete is Not checked.

CLAUDE.md: unavailable, grey, "Not checked", means the lookup did not
complete. When the address lookup for mta-sts.<domain> times out, or the read
of the policy file times out, this audit never read the policy, so it cannot
call it "Could be stronger". A BIMI logo fetch that did not complete is the
same: the logo was not checked, which is not a finding about the logo.
"""
from unittest.mock import patch

import requests

import checks_extra
from checks_extra import HostResolutionError
from conftest import FakeZone, fake_dns
from result_transformer import transform_bimi, transform_mta_sts

D = "t.test"


def _zone():
    return FakeZone({
        D: {"MX": [(10, f"mail.{D}")], "A": ["203.0.113.1"]},
        f"mail.{D}": {"A": ["203.0.113.25"]},
        f"_mta-sts.{D}": {"TXT": ["v=STSv1; id=abc"]},
        f"_dmarc.{D}": {"TXT": [f"v=DMARC1; p=reject; rua=mailto:r@{D}"]},
        f"default._bimi.{D}": {"TXT": [f"v=BIMI1; l=https://img.{D}/logo.svg"]},
    })


def _raise(exc):
    def _fetch(*args, **kwargs):
        raise exc
    return _fetch


def _mta_sts(exc):
    with fake_dns(_zone()), patch.object(checks_extra, "_safe_fetch", _raise(exc)):
        raw = checks_extra.check_mta_sts(D)
    return raw, transform_mta_sts(raw, D)


def test_a_transient_address_lookup_failure_is_not_checked():
    raw, card = _mta_sts(HostResolutionError("timed out", transient=True))
    assert card["status"] == "unavailable", card["verdict"]
    assert card["pill_label"] == "Not checked"
    assert "Could be stronger" not in str(card)
    assert f"mta-sts.{D}" in card["explanation"]


def test_a_read_timeout_is_not_checked():
    raw, card = _mta_sts(requests.exceptions.ReadTimeout("read timed out"))
    assert card["status"] == "unavailable", card["verdict"]
    assert "policy" in card["explanation"].lower()


def test_a_txt_record_error_still_fails_when_the_fetch_did_not_complete():
    zone = _zone()
    zone.add(f"_mta-sts.{D}", "TXT", ["v=STSv1; id=abc", "v=STSv1; id=def"])
    with fake_dns(zone), patch.object(checks_extra, "_safe_fetch",
                                      _raise(requests.exceptions.ReadTimeout("x"))):
        raw = checks_extra.check_mta_sts(D)
    assert transform_mta_sts(raw, D)["status"] == "fail"


def test_a_bimi_logo_lookup_that_did_not_complete_is_no_warning():
    with fake_dns(_zone()), patch.object(
            checks_extra, "_safe_fetch",
            _raise(HostResolutionError("timed out", transient=True))):
        raw = checks_extra.check_bimi(D)
    warnings = [i for i in raw["issues"]
                if i["severity"] == "warning" and "resolve" in i["issue"]]
    assert not warnings, warnings
    card = transform_bimi(raw, D)
    assert any("not checked" in d["text"].lower() for d in card["details"]), card["details"]
