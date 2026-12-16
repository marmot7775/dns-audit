"""Findings from the 2026-10-28 field check (proton.me, uoregon.edu,
dns-audit.com): DANE on a hosted provider's MX, broad SPF ranges named in
each warning, and a BIMI declination record."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from conftest import FakeZone
from result_transformer import (
    _roadmap_fix_text, transform_bimi, transform_dane,
)


def test_dane_on_proofpoint_mx_is_not_the_owners_to_publish():
    raw = {"has_tlsa": False, "dnssec_validated": True, "mx_hosts_checked": 2,
           "tlsa_records": [{"mx_host": "mxa-1.gslb.pphosted.com", "found": False}],
           "mx_providers": ["Proofpoint"], "mx_host_providers": ["Proofpoint", "Proofpoint"],
           "mx_hostnames": ["mxa-1.gslb.pphosted.com", "mxb-1.gslb.pphosted.com"]}
    card = transform_dane(raw, "u.test")
    assert card["pill_label"] == "Does not apply"
    assert not card["fix"]
    assert "_25._tcp" not in card["explanation"]
    assert not any("ready for DANE" in d["text"] for d in card["details"])


def test_dane_on_own_mx_keeps_the_steps():
    raw = {"has_tlsa": False, "dnssec_validated": True, "mx_hosts_checked": 1,
           "tlsa_records": [{"mx_host": "mx.u.test", "found": False}],
           "mx_providers": [], "mx_host_providers": [""], "mx_hostnames": ["mx.u.test"]}
    card = transform_dane(raw, "u.test")
    assert "_25._tcp" in card["fix"]
    assert "domain. 2. Generate" in _roadmap_fix_text(card)


def test_bimi_declination_is_absent_and_not_configured():
    raw = {"status": "info", "record": "v=BIMI1; l=; a=;", "records_found": 1,
           "logo_url": None, "vmc_url": None, "issues": []}
    card = transform_bimi(raw, "p.test")
    assert card["status"] == "absent"
    assert card["configured"] is False
    assert card["declined"] is True


def test_spf_broad_ranges_name_each_range(audit):
    # The card's colour for these ranges is #307's call (amber from an IPv4
    # /8 or IPv6 /16), so only the wording is checked here.
    rec = "v=spf1 ip4:128.223.0.0/16 ip6:2001:468::/32 ip6:2607:8400::/32 ~all"
    zone = FakeZone({"s.test": {"TXT": [rec], "MX": [(10, "mx.s.test")]},
                     "mx.s.test": {"A": ["203.0.113.2"]}})
    card = next(c for c in audit(zone, "s.test", scope="complete")["checks"] if c["name"] == "SPF")
    warns = [d["text"] for d in card["details"] if d["type"] == "warning"]
    assert len(warns) == 3 and len(set(warns)) == 3
    for r in ("128.223.0.0/16", "2001:468::/32", "2607:8400::/32"):
        assert any(r in w for w in warns)
