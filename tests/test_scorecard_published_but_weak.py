"""The provider scorecard tells a weak record from a missing one.

dns-audit.com publishes an MTA-STS policy in testing mode, a warn card. On
2026-11-28 the Domain Enabled column said no for MTA-STS, the same answer a
domain with no policy at all gets. A warn card is now partial, a failing
one broken, and only an absent one no.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import result_transformer as rt  # noqa: E402


def _features(status):
    checks = [{"name": n, "status": status} for n in ("MTA-STS", "TLS-RPT", "DANE", "BIMI")]
    return rt._check_domain_features({}, checks)


def test_warn_is_partial_not_no():
    f = _features("warn")
    assert (f["mta_sts"], f["tls_rpt"], f["dane"], f["bimi"]) == ("partial",) * 4


def test_each_card_state_maps_to_its_own_answer():
    assert _features("pass")["mta_sts"] == "yes"
    assert _features("fail")["mta_sts"] == "broken"
    assert _features("absent")["mta_sts"] == "no"
    assert _features("unavailable")["mta_sts"] == "unknown"


def test_app_js_renders_every_state():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(root, "static", "app.js"), encoding="utf-8") as fh:
        js = fh.read()
    for state in ("yes", "partial", "broken", "no"):
        assert f"row.domain_status === '{state}'" in js, state
