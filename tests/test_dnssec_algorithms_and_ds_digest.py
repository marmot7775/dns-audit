"""DNSSEC card: algorithms and DS digest types are judged against the IANA
registries, and the card's sentences agree with what was observed.

- Algorithm 12 (GOST R 34.10-2001) is MUST NOT for signing and validation,
  the same row as 1, 3 and 6.
- An algorithm validators rarely implement (17, 23, private or unassigned
  numbers) leaves the zone treated as unsigned (RFC 4035 section 5.2) unless
  a widely supported algorithm signs it too.
- DS digest type 1 (SHA-1) is MUST NOT for delegation.
- A chain that validates with a legacy algorithm is not "cannot verify".
- The AD flag without a directly observed DS is not "unanchored".
"""
import os
import sys
from unittest.mock import MagicMock, patch

import dns.exception
import dns.flags
import dns.resolver
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import audit_engine
import result_transformer


class _Key:
    def __init__(self, algorithm):
        self.algorithm = algorithm

    def __str__(self):
        return f"257 3 {self.algorithm} AAAA=="


class _Ds:
    def __init__(self, algorithm, digest_type):
        self.algorithm = algorithm
        self.digest_type = digest_type


class _Answer(list):
    def __init__(self, items, ad_flag=False):
        super().__init__(items)
        self.response = MagicMock()
        self.response.flags = dns.flags.AD if ad_flag else 0


def _run(algorithms, ds_digests=(2,), ad=True):
    """Raw result and card for a zone with these DNSKEY algorithms and DS
    digest types. ds_digests=None means no DS could be seen."""
    dnskey = _Answer([_Key(a) for a in algorithms], ad_flag=ad)
    resolver = MagicMock()

    def _resolve(name, qtype):
        if qtype == "DNSKEY":
            return dnskey
        if qtype == "DS":
            if ds_digests is None:
                raise dns.resolver.NoAnswer()
            return _Answer([_Ds(algorithms[0], d) for d in ds_digests])
        raise dns.exception.DNSException(f"not exercised: {qtype}")

    resolver.resolve.side_effect = _resolve
    with patch.object(audit_engine, "_get_dnssec_resolver", return_value=resolver), \
         patch("dns.query.udp", side_effect=dns.exception.DNSException("blocked")), \
         patch("dns.query.tcp", side_effect=dns.exception.DNSException("blocked")), \
         patch("audit_engine._lookup_ttl", return_value=None):
        raw = audit_engine._raw_check_dnssec("t.test")
    return raw, result_transformer.transform_dnssec(raw, "t.test")


def _text(card):
    return " ".join(d["text"] for d in card["details"])


def test_modern_algorithm_with_sha256_ds_passes():
    raw, card = _run([13])
    assert card["status"] == "pass"
    assert card["explanation"].startswith("DNSSEC is on.")
    assert raw["ds_digest_types"] == [2]


def test_algorithm_12_is_deprecated_like_1_3_and_6():
    raw, card = _run([12])
    assert raw["algorithms"][0]["deprecated"] is True
    assert card["status"] == "fail"
    assert "Unknown" not in card["verdict"] + _text(card)
    assert "DNSSEC is on" not in card["explanation"]
    assert "treat it as unsigned" in card["explanation"]


@pytest.mark.parametrize("algorithm", [17, 18, 23, 253, 99])
def test_rarely_supported_or_unassigned_algorithm_alone_is_amber(algorithm):
    raw, card = _run([algorithm])
    assert card["status"] == "warn"
    line = next(d for d in card["details"] if d["text"].startswith(f"Algorithm {algorithm}:"))
    assert line["type"] == "warning"
    assert "DNSSEC is on" not in card["explanation"]
    assert "treat it as unsigned" in card["explanation"]
    assert "cryptographically signed" not in card["verdict"]
    assert card["fix"]


def test_rarely_supported_algorithm_beside_a_supported_one_passes():
    raw, card = _run([13, 17])
    assert card["status"] == "pass"
    line = next(d for d in card["details"] if d["text"].startswith("Algorithm 17:"))
    assert line["type"] == "info"


def test_sha1_only_ds_is_amber_and_named():
    raw, card = _run([13], ds_digests=(1,))
    assert raw["ds_digest_types"] == [1]
    assert card["status"] == "warn"
    assert "SHA-1" in _text(card)
    assert "SHA-256" in card["fix"]
    # The chain validates: the weakness is the digest.
    assert "cannot verify" not in card["explanation"]


def test_sha1_ds_beside_a_sha256_ds_passes():
    raw, card = _run([13], ds_digests=(1, 2))
    assert card["status"] == "pass"


@pytest.mark.parametrize("digest", [5, 6, 77])
def test_ds_digest_few_resolvers_support_is_amber(digest):
    """Validation is MAY in the registry (5, 6) or the number is unassigned."""
    raw, card = _run([13], ds_digests=(digest,))
    assert card["status"] == "warn"
    assert "treat it as unsigned" in card["explanation"]


def test_deprecated_gost_ds_digest_alone_fails_like_a_deprecated_algorithm():
    """Digest type 3 is MUST NOT for delegation and validation (RFC 9906)."""
    raw, card = _run([13], ds_digests=(3,))
    assert card["status"] == "fail"
    assert "digest type 3" in _text(card)
    assert "DNSSEC is on" not in card["explanation"]
    assert "treat it as unsigned" in card["explanation"]
    assert "SHA-256" in card["fix"]


def test_deprecated_ds_digest_beside_a_sha256_ds_passes():
    raw, card = _run([13], ds_digests=(2, 3))
    assert card["status"] == "pass"


def test_sha1_algorithms_are_described_as_the_registry_has_them():
    """5 and 7: MUST NOT for signing, still validated (RFC 9905)."""
    for algorithm in (5, 7):
        raw, card = _run([algorithm])
        issue = next(i for i in raw["issues"] if i["issue"].startswith("Legacy DNSSEC"))
        assert "MUST NOT" in issue["plain_english"] and "RFC 9905" in issue["plain_english"]
        assert card["status"] == "warn"


def test_rsa_sha512_validates_everywhere_but_is_not_called_strong():
    """10: validators MUST implement it; signing is NOT RECOMMENDED."""
    raw, card = _run([10])
    assert card["status"] == "pass"
    assert "strong" not in _text(card)


def test_legacy_algorithm_on_a_validating_chain_does_not_say_cannot_verify():
    raw, card = _run([7])
    assert card["status"] == "warn"
    assert "cannot verify" not in card["explanation"]
    assert "none of DNSSEC's protection" not in card["explanation"]
    assert "DS record present at parent" in _text(card)


def test_ad_flag_without_an_observed_ds_is_not_called_unanchored():
    raw, card = _run([13], ds_digests=None, ad=True)
    assert raw["has_ds"] is False
    assert card["status"] == "pass"
    assert card.get("pill_label") != "Signed but unanchored"
    assert "unanchored" not in card["verdict"]
    assert card["fix"] is None


def test_no_ds_and_no_ad_flag_is_still_unanchored():
    raw, card = _run([13], ds_digests=None, ad=False)
    assert card["status"] == "warn"
    assert card["pill_label"] == "Signed but unanchored"
    assert "cannot verify" in card["explanation"]


def test_dane_agrees_that_an_ad_validated_zone_is_signed():
    from conftest import FakeZone, fake_dns
    raw, _card = _run([13], ds_digests=None, ad=True)
    zone = FakeZone({
        "_25._tcp.mail.t.test": {"TLSA": [(3, 1, 1, "ab" * 32)]},
    }, ad_flag=True)
    raw_results = {
        "mx": {"mx_details": [{"hostname": "mail.t.test", "resolved": True}]},
        "dnssec": raw,
    }
    with fake_dns(zone):
        dane = audit_engine._raw_check_dane("t.test", raw_results)
    assert dane["dnssec_validated"] is True
    card = result_transformer.transform_dane(dane, "t.test")
    assert "no DS record at the parent" not in _text(card)
