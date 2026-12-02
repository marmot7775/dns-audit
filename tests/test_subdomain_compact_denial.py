"""A probed subdomain exists only when it answers with records.

Zones signed with compact denial (RFC 9824, Cloudflare's default for
DNSSEC) never return NXDOMAIN. A name that does not exist gets NOERROR, no
data, and an NSEC bitmap holding NXNAME. The probe used to count any reply
as existence, so on dns-audit.com and example.com (2026-11-28) all twenty
probed names showed as existing, "20 subdomains discovered", each one
"Inherits sp=reject" where np= applies. RFC 9091 section 2.7, carried into
RFC 9989, calls a name with no A, AAAA or MX data non-existent.

A wildcard is different: every name really answers, so every name exists to
a receiver. The section says the domain has a wildcard instead of claiming
twenty discoveries.
"""
import os
import sys

import dns.resolver

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from conftest import FakeAnswer, FakeZone, _AddressRdata  # noqa: E402
from test_verdict_names_broken_records import _zone  # noqa: E402

DOMAIN = "compact-denial.test"


class _CompactDenialZone(FakeZone):
    """Answers every undeclared name under the domain with no data."""

    def resolve(self, name, rdtype="A", *args, **kwargs):
        try:
            return super().resolve(name, rdtype, *args, **kwargs)
        except dns.resolver.NXDOMAIN:
            if str(name).rstrip(".").lower().endswith("." + DOMAIN):
                raise dns.resolver.NoAnswer()
            raise


class _WildcardZone(FakeZone):
    """A wildcard A record: every undeclared label under the domain answers."""

    def resolve(self, name, rdtype="A", *args, **kwargs):
        try:
            return super().resolve(name, rdtype, *args, **kwargs)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            label = str(name).rstrip(".").lower()
            if (str(rdtype).upper() == "A" and label.endswith("." + DOMAIN)
                    and not label.startswith("_") and "._" not in label):
                return FakeAnswer([_AddressRdata("203.0.113.99")])
            raise


def _base(zone_cls, extra=None):
    plain = _zone("v=DMARC1; p=reject; sp=quarantine; np=reject; "
                  "rua=mailto:dmarc@compact-denial.test",
                  "v=spf1 mx -all", domain=DOMAIN, extra=extra)
    zone = zone_cls()
    zone._records = plain._records
    return zone


def test_compact_denial_names_do_not_exist(audit):
    sa = audit(_base(_CompactDenialZone), DOMAIN, dkim_selector="s1")["subdomain_audit"]

    assert sa["subdomains"]
    assert not any(r["exists"] for r in sa["subdomains"])
    assert sa["summary_lines"][0].startswith("0 subdomains discovered")
    # np=reject applies to names that do not exist, not sp=quarantine.
    for row in sa["subdomains"]:
        assert row["policy_display"] == "np=reject", row
    assert sa["wildcard"] is False


def test_compact_denial_still_finds_a_real_subdomain(audit):
    zone = _base(_CompactDenialZone,
                 extra={f"billing.{DOMAIN}": {"A": ["203.0.113.40"]}})
    sa = audit(zone, DOMAIN, dkim_selector="s1")["subdomain_audit"]

    existing = [r["subdomain"] for r in sa["subdomains"] if r["exists"]]
    assert existing == [f"billing.{DOMAIN}"]
    row = next(r for r in sa["subdomains"] if r["exists"])
    assert row["policy_display"] == "Inherits sp=quarantine"


def test_a_wildcard_is_named_rather_than_counted_as_discovery(audit):
    sa = audit(_base(_WildcardZone), DOMAIN, dkim_selector="s1")["subdomain_audit"]

    assert sa["wildcard"] is True
    assert all(r["exists"] for r in sa["subdomains"])
    assert any("wildcard record" in line for line in sa["summary_lines"])
