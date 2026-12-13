"""A catch-all TXT record does not stop DKIM discovery.

Discovery asks for a random selector first. Any TXT answer used to end the
sweep, so a zone with "* TXT v=spf1 -all" (a common hardening record) lost
a real, explicitly published key, and the card said it "looked up 0 common
selector names and found no public key". Only a wildcard that answers with
a key record makes every selector appear to exist. Anything else is passed
over at each name, because the probes take key records only.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from conftest import FakeZone  # noqa: E402
from dkim_fixtures import CLEAN, DOMAIN, card, records, requirement, texts  # noqa: E402


class _WildcardZone(FakeZone):
    """Answers a TXT query for any undeclared name under the domain with the
    wildcard's value."""

    def __init__(self, zone_records, wildcard, under=DOMAIN):
        super().__init__(zone_records)
        self._wildcard = wildcard
        self._under = "." + under

    def resolve(self, name, rdtype="A", *args, **kwargs):
        key = self._key(name, rdtype)
        if key[1] == "TXT" and key[0].endswith(self._under) and key not in self._records:
            self.queries.append(key)
            return FakeZone({key[0]: {"TXT": [self._wildcard]}}).resolve(name, rdtype)
        return super().resolve(name, rdtype, *args, **kwargs)


def _with_key():
    zone_records = records({"google": CLEAN})
    return zone_records


def test_explicit_key_is_found_behind_a_wildcard_spf_record(audit):
    result = audit(_WildcardZone(_with_key(), "v=spf1 -all"), DOMAIN)
    dkim = card(result)
    assert dkim["status"] == "pass", dkim["verdict"]
    assert dkim["verdict"] == "1 DKIM public key published in DNS"
    assert any(t.startswith("google: 2048-bit RSA key") for t in texts(result))
    assert requirement(result)["status"] == "met"


def test_wildcard_txt_with_no_key_reports_a_real_search(audit):
    result = audit(_WildcardZone(records(), "v=spf1 -all"), DOMAIN)
    dkim = card(result)
    assert dkim["status"] == "unavailable"
    assert "looked up 0 common" not in dkim["explanation"]
    assert not any(t.startswith("Checked 0 ") for t in texts(result))
    assert not any("wildcard" in t.lower() for t in texts(result))


def test_wildcard_that_serves_a_key_is_said_in_its_own_words(audit):
    """Still not confirmed on discovery, as before, but the card no longer
    claims a search of 0 names that found nothing."""
    result = audit(_WildcardZone(records(), CLEAN, under=f"_domainkey.{DOMAIN}"), DOMAIN)
    dkim = card(result)
    assert dkim["status"] == "unavailable"
    assert dkim["pill_label"] == "Not confirmed"
    assert "looked up 0 common" not in dkim["explanation"]
    assert "did not look up selector names" in dkim["explanation"]
    assert not any(t.startswith("Checked 0 ") for t in texts(result))
    assert "Selector names were not looked up, because a wildcard record would answer " \
           "every one of them" in texts(result)
    row = requirement(result)
    assert row["status"] == "unknown"
    assert "No key found under common names" not in row["note"]
    note = result["resilience"]["mechanisms"]["dkim"]["note"]
    assert "wildcard" in note


def test_named_selector_passes_behind_a_key_wildcard(audit):
    result = audit(_WildcardZone(records(), CLEAN, under=f"_domainkey.{DOMAIN}"), DOMAIN,
                   dkim_selector="sel1")
    assert card(result)["status"] == "pass"
