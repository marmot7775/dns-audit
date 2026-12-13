"""DANE card: a TLSA record no sender can use is not protection.

RFC 6698 section 4.1: a record with a certificate usage, selector or matching
type the client does not understand, or with malformed comparison data, is
unusable. RFC 7672 section 3.1.3: SMTP clients may treat the PKIX usages (0
and 1) as unusable. Section 2.2: when every record is unusable the sender
does not authenticate the server.
"""
import pytest

from conftest import FakeZone

D = "t.test"
GOOD = "ab" * 32


def _audit(audit, *tlsa, extra=None):
    records = {
        D: {"MX": [(10, f"mail.{D}")], "A": ["192.0.2.10"]},
        f"mail.{D}": {"A": ["192.0.2.25"]},
        f"_25._tcp.mail.{D}": {"TLSA": list(tlsa)},
    }
    records.update(extra or {})
    return audit(FakeZone(records, ad_flag=True), D, scope="complete")


def _card(result, name="DANE"):
    return next(c for c in result["checks"] if c["name"] == name)


def _text(card):
    return " ".join(d["text"] for d in card["details"])


def test_usable_record_is_protected(audit):
    card = _card(_audit(audit, (3, 1, 1, GOOD)))
    assert card["status"] == "pass", card["details"]
    assert card["verdict"] == "DANE-protected (1/1 MX hosts)"


@pytest.mark.parametrize("tlsa, named", [
    ((3, 1, 1, "ab" * 10), "32 bytes"),          # SHA-256 digest of 10 bytes
    ((3, 1, 2, "ab" * 32), "64 bytes"),          # SHA-512 needs 64
    ((4, 1, 1, GOOD), "certificate usage 4"),
    ((3, 2, 1, GOOD), "selector 2"),
    ((3, 1, 3, GOOD), "matching type 3"),
])
def test_malformed_record_fails_and_names_the_field(audit, tlsa, named):
    result = _audit(audit, tlsa)
    card = _card(result)
    assert card["status"] == "fail", card
    assert card["verdict"] == "TLSA records published, but none that senders can use"
    assert named in _text(card)
    assert "can verify your mail server" not in card["explanation"]
    assert card["fix"]
    row = next(i for i in result["security_roadmap"]["items"] if i["protocol"] == "DANE")
    assert row["priority"] == "high"


@pytest.mark.parametrize("tlsa", [(1, 1, 1, GOOD), (0, 0, 1, GOOD)])
def test_pkix_only_is_amber_and_not_called_protected(audit, tlsa):
    card = _card(_audit(audit, tlsa))
    assert card["status"] == "warn"
    assert "DANE-protected" not in card["verdict"]
    # RFC 7672 section 3.1.3: senders MAY treat these as unusable.
    assert card["verdict"] == "TLSA records published, but senders may ignore them"
    assert "section 3.1.3" in card["explanation"]
    assert "can verify your mail server" not in card["explanation"]


def test_usable_record_beside_a_pkix_one_is_protected_with_a_warning(audit):
    card = _card(_audit(audit, (3, 1, 1, GOOD), (1, 1, 1, GOOD)))
    assert card["status"] == "warn"
    assert card["verdict"] == "DANE-protected (1/1 MX hosts)"


def test_usable_record_beside_a_malformed_one_fails_but_host_counts(audit):
    card = _card(_audit(audit, (3, 1, 1, GOOD), (3, 1, 1, "ab" * 10)))
    assert card["status"] == "fail"
    assert card["verdict"] == (
        "DANE-protected (1/1 MX hosts), with a TLSA record that cannot be used")
    assert "32 bytes" in card["fix"] or "32-byte" in card["fix"]


def test_one_host_usable_and_one_not_counts_only_the_usable_host(audit):
    extra = {
        D: {"MX": [(10, f"mail.{D}"), (20, f"mx2.{D}")], "A": ["192.0.2.10"]},
        f"mx2.{D}": {"A": ["192.0.2.26"]},
        f"_25._tcp.mx2.{D}": {"TLSA": [(1, 1, 1, GOOD)]},
    }
    card = _card(_audit(audit, (3, 1, 1, GOOD), extra=extra))
    assert card["status"] == "warn"
    assert card["verdict"].startswith("DANE-protected on 1/2 MX hosts")


def test_a_raw_result_without_usability_fields_reads_as_usable():
    """Results stored before the field existed."""
    from result_transformer import transform_dane
    card = transform_dane({
        "has_tlsa": True, "dnssec_validated": True, "mx_hosts_checked": 1,
        "mx_hosts_with_tlsa": 1, "issues": [],
        "tlsa_records": [{"mx_host": "mx.example.com", "found": True, "validated": True,
                          "records": [{"usage_name": "DANE-EE", "selector_name": "SPKI",
                                       "matching_type_name": "SHA-256"}]}],
    }, "example.com")
    assert card["status"] == "pass"
    assert card["verdict"] == "DANE-protected (1/1 MX hosts)"


def test_private_use_field_values_are_not_ones_a_sender_understands(audit):
    """255 is reserved for private use in all three registries."""
    card = _card(_audit(audit, (255, 1, 1, GOOD)))
    assert card["status"] == "fail"
    assert "certificate usage 255" in _text(card)


def test_full_certificate_matching_with_no_data_is_malformed(audit):
    card = _card(_audit(audit, (3, 1, 0, "")))
    assert card["status"] == "fail"
    assert "empty" in _text(card)


def test_headline_and_pdf_read_the_failing_card(audit):
    result = _audit(audit, (3, 1, 1, "ab" * 10))
    card = _card(result)
    assert card["status"] == "fail"
    import json
    blob = json.dumps(result)
    assert "DANE-protected" not in blob
