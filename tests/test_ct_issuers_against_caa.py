"""Certificate Transparency issuers held against the CAA record.

The CAA card says CT logs can detect issuance by a CA the record does not
name. That comparison has to give one answer on both paths that draw the CT
card: the full audit, where CT runs beside CAA, and the card's own retry
(/api/ct). A certificate from the CA the record names is never a mismatch,
whatever its intermediate is called, and one from another known CA always is.
"""
import os
import sys
from datetime import datetime, timedelta, timezone

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import audit_engine
from conftest import FakeZone, fake_dns

D = "ctcaa.test"


def _zone(caa):
    records = {
        D: {
            "NS": ["ns1.ctcaa.test", "ns2.ctcaa.test"],
            "CAA": [(0, "issue", ca) for ca in caa] if isinstance(caa, list) else caa,
        },
    }
    if not records[D]["CAA"]:
        del records[D]["CAA"]
    return FakeZone(records)


def _cert(issuer, name=D, serial="01"):
    now = datetime.now(timezone.utc)
    return {
        "serial_number": serial,
        "issuer_name": issuer,
        "common_name": name,
        "name_value": name,
        "not_before": (now - timedelta(days=10)).strftime("%Y-%m-%dT%H:%M:%S"),
        "not_after": (now + timedelta(days=60)).strftime("%Y-%m-%dT%H:%M:%S"),
    }


@pytest.fixture(autouse=True)
def _clean_ct_cache():
    audit_engine._ct_cache.pop(D, None)
    audit_engine._ct_timeout_cache.pop(D, None)
    yield
    audit_engine._ct_cache.pop(D, None)
    audit_engine._ct_timeout_cache.pop(D, None)


def _full(caa, certs):
    with fake_dns(_zone(caa), ct_certs=certs):
        result = audit_engine.run_full_audit(D, scope="dns_security")
    return next(c for c in result["checks"] if c["name"] == "Certificate Transparency")


def _retry(caa, certs):
    with fake_dns(_zone(caa), ct_certs=certs):
        return audit_engine.retry_ct_card(D)


GODADDY = "C=US, O=GoDaddy.com, Inc., CN=Go Daddy Secure Certificate Authority - G2"

SAME_CA = [
    ("letsencrypt.org", "C=US, O=Let's Encrypt, CN=R11"),
    ("letsencrypt.org", "C=US, O=Let's Encrypt, CN=E5"),
    ("pki.goog", "C=US, O=Google Trust Services, CN=WR2"),
    ("sectigo.com", "C=AT, O=ZeroSSL, CN=ZeroSSL RSA Domain Secure Site CA"),
    ("sectigo.com", "C=GB, O=Sectigo Limited, CN=Sectigo RSA Domain Validation Secure Server CA"),
    ("amazontrust.com", "C=US, O=Amazon, CN=Amazon RSA 2048 M02"),
    ("amazon.com", "C=US, O=Amazon, CN=Amazon RSA 2048 M02"),
    ("digicert.com", "C=US, O=DigiCert Inc, CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1"),
    ("digicert.com", "C=US, O=DigiCert Inc, CN=GeoTrust TLS RSA CA G1"),
    ("godaddy.com", GODADDY),
]


@pytest.mark.parametrize("caa,issuer", SAME_CA)
def test_a_certificate_from_the_named_ca_is_not_a_mismatch_on_either_path(caa, issuer):
    for run in (_retry, _full):
        audit_engine._ct_cache.pop(D, None)
        card = run([caa], [_cert(issuer)])
        assert card["status"] == "pass", (run.__name__, card["status"], card["details"])
        assert card["pill_label"] != "CAA mismatch"
        assert card["fix"] is None


def test_a_certificate_from_another_ca_is_flagged_in_the_full_audit():
    card = _full(["letsencrypt.org"], [_cert(GODADDY)])
    assert card["status"] == "warn"
    assert card["pill_label"] == "CAA mismatch"
    assert any("CAA only allows" in d["text"] for d in card["details"])


def test_a_certificate_from_another_ca_is_flagged_on_the_retry():
    card = _retry(["letsencrypt.org"], [_cert(GODADDY)])
    assert card["status"] == "warn"
    assert card["pill_label"] == "CAA mismatch"


def test_both_paths_agree_whichever_runs_first():
    # Retry first, then a full audit served from the retry's cache.
    assert _retry(["letsencrypt.org"], [_cert("C=US, O=Let's Encrypt, CN=R11")])["status"] == "pass"
    assert _full(["letsencrypt.org"], None)["status"] == "pass"
    audit_engine._ct_cache.pop(D, None)
    # Full audit first, then the retry served from the audit's cache.
    assert _full(["letsencrypt.org"], [_cert(GODADDY)])["status"] == "warn"
    assert _retry(["letsencrypt.org"], None)["status"] == "warn"


def test_a_cached_certificate_list_is_compared_with_the_current_caa_record():
    """The list is cached for a day. A CAA record changed since must not be
    answered from the comparison made when the list was fetched."""
    assert _full(["letsencrypt.org"], [_cert(GODADDY)])["status"] == "warn"
    assert _full(["letsencrypt.org", "godaddy.com"], None)["status"] == "pass"
    assert _retry(["letsencrypt.org"], None)["status"] == "warn"
    assert _full([], None)["status"] == "pass"


def test_an_issuer_this_audit_cannot_place_is_not_called_a_mismatch():
    card = _full(["letsencrypt.org"], [_cert("C=XX, O=Example Trust Co, CN=Example Issuing CA 7")])
    assert card["status"] == "pass"
    assert card["fix"] is None
    texts = [d["text"] for d in card["details"]]
    assert any("Example Issuing CA 7" in t and "cannot tell" in t for t in texts), texts
    assert not any("CAA only allows" in t for t in texts)


def test_a_caa_domain_this_audit_does_not_know_is_not_called_a_mismatch():
    card = _full(["ca.example"], [_cert(GODADDY)])
    assert card["status"] == "pass"
    assert any("cannot tell" in d["text"] for d in card["details"])


def test_a_ca_named_only_for_wildcards_is_allowed():
    caa = [(0, "issue", "letsencrypt.org"), (0, "issuewild", "godaddy.com")]
    card = _full(caa, [_cert(GODADDY, name="*." + D)])
    assert card["status"] == "pass"


def test_comparing_does_not_change_the_cached_result():
    _full(["letsencrypt.org"], [_cert(GODADDY)])
    cached = audit_engine._get_cached_ct(D)
    before = (cached["status"], len(cached["issues"]), len(cached["caa_mismatches"]))
    _retry(["godaddy.com"], None)
    _retry(["letsencrypt.org"], None)
    assert (cached["status"], len(cached["issues"]), len(cached["caa_mismatches"])) == before
