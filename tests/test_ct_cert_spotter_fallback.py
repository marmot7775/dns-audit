"""Certificate Transparency falls back to Cert Spotter (2026-10-25).

crt.sh often times out. When it does not answer, the check asks SSLMate's
Cert Spotter for the same certificates, dedupes them by certificate, and
the card names the source. Only when both fail is the card Not checked.
"""
import os
import sys
from unittest.mock import patch

import pytest
import requests

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import audit_engine
import result_transformer

D = "doc44.test"

SPOTTER = [
    {"id": "1", "cert_sha256": "aa", "dns_names": [f"*.{D}", D],
     "issuer": {"name": "C=US, O=Google Trust Services, CN=WE1"},
     "not_before": "2026-08-07T13:51:05Z", "not_after": "2099-11-05T14:49:30Z"},
    {"id": "2", "cert_sha256": "aa", "dns_names": [f"*.{D}", D],
     "issuer": {"name": "C=US, O=Google Trust Services, CN=WE1"},
     "not_before": "2026-08-07T13:51:05Z", "not_after": "2099-11-05T14:49:30Z"},
    {"id": "3", "cert_sha256": "bb", "dns_names": [f"mail.{D}"],
     "issuer": {"name": "C=US, O=Let's Encrypt, CN=R11"},
     "not_before": "2026-09-01T00:00:00Z", "not_after": "2099-12-01T00:00:00Z"},
]


class _Resp:
    def __init__(self, status, payload):
        self.status_code = status
        self._payload = payload
        self.content = b"x"
        self.text = "x"

    def json(self):
        return self._payload

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.exceptions.HTTPError(str(self.status_code))


@pytest.fixture(autouse=True)
def _no_cache():
    audit_engine._ct_cache.clear()
    audit_engine._ct_timeout_cache.clear()
    yield
    audit_engine._ct_cache.clear()
    audit_engine._ct_timeout_cache.clear()


def _get(crt, spotter):
    spotter_calls = []

    def get(url, *a, **kw):
        if "crt.sh" in url:
            if isinstance(crt, Exception):
                raise crt
            return crt
        if "certspotter" in url:
            if isinstance(spotter, Exception):
                raise spotter
            spotter_calls.append(url)
            # The page after the last one is empty: Cert Spotter's end of list.
            if len(spotter_calls) > 1:
                return _Resp(200, [])
            return spotter
        raise requests.exceptions.ConnectionError("no network")
    return get


def _raw(crt, spotter):
    with patch("http_tls.get", _get(crt, spotter)):
        return audit_engine._raw_check_ct_uncached(D, {})


def test_a_crt_sh_timeout_falls_back_to_cert_spotter():
    raw = _raw(requests.exceptions.Timeout(), _Resp(200, SPOTTER))
    assert raw["source"] == "Cert Spotter"
    # Two rows for one certificate count once.
    assert raw["total_certs"] == 2
    assert raw["partial"] is False
    card = result_transformer.transform_ct(raw, D)
    assert card["status"] == "pass"
    assert "Source: Cert Spotter." in card["explanation"]


def test_crt_sh_answering_is_named_as_the_source():
    rows = [{"serial_number": "1", "issuer_name": "CN=R11", "common_name": D, "name_value": D,
             "not_before": "2026-09-01T00:00:00", "not_after": "2099-12-01T00:00:00"}]
    raw = _raw(_Resp(200, rows), requests.exceptions.ConnectionError())
    assert raw["source"] == "crt.sh"
    assert "Source: crt.sh." in result_transformer.transform_ct(raw, D)["explanation"]


@pytest.mark.parametrize("spotter", [_Resp(429, {}), requests.exceptions.Timeout(), _Resp(200, {"no": "list"})])
def test_both_failing_is_not_checked(spotter):
    raw = _raw(requests.exceptions.Timeout(), spotter)
    card = result_transformer.transform_ct(raw, D)
    assert card["status"] == "unavailable"
    assert "Cert Spotter" in card["explanation"]


def test_the_card_no_longer_claims_every_certificate():
    raw = _raw(requests.exceptions.Timeout(), _Resp(200, SPOTTER))
    text = result_transformer.transform_ct(raw, D)["explanation"]
    assert "record of all certificates" not in text
    assert "except names hidden behind a wildcard" in text
    assert "private certificate authority never appear" in text


# Issue 273: crt.sh timing out and Cert Spotter failing another way is not a
# double timeout.
@pytest.mark.parametrize("spotter", [_Resp(429, {}), _Resp(200, {"no": "list"})])
def test_crt_timeout_then_other_cert_spotter_failure_is_not_a_double_timeout(spotter):
    raw = _raw(requests.exceptions.Timeout(), spotter)
    assert raw["unavailable_reason"] == "request_error"
    text = result_transformer.transform_ct(raw, D)["explanation"]
    assert "answered in time" not in text
    assert "neither returned a result" in text


def test_a_double_timeout_is_still_a_timeout():
    raw = _raw(requests.exceptions.Timeout(), requests.exceptions.Timeout())
    assert raw["unavailable_reason"] == "timeout"


# Issue 274: Cert Spotter pages oldest first with an `after` cursor, and the
# only end of the list it documents is an empty page (no Link header, no
# count). A page with rows means another has to be asked for.
def _paged(payload):
    return _Resp(200, payload)


def _page(first_id, n):
    return [{"id": str(first_id + i), "cert_sha256": f"h{first_id + i}", "dns_names": [f"h{first_id + i}.{D}"],
             "issuer": {"name": "O=Let's Encrypt, CN=R11"},
             "not_before": "2026-09-01T00:00:00Z", "not_after": "2099-12-01T00:00:00Z"} for i in range(n)]


def _paged_get(pages):
    calls = []

    def get(url, *a, params=None, **kw):
        if "crt.sh" in url:
            raise requests.exceptions.Timeout()
        calls.append(dict((k, v) for k, v in params if k == "after"))
        return pages[len(calls) - 1]
    return get, calls


def _paged_raw(pages):
    get, calls = _paged_get(pages)
    with patch("http_tls.get", get):
        return audit_engine._raw_check_ct_uncached(D, {}), calls


def test_cert_spotter_follows_pages_with_the_after_cursor_to_the_empty_page():
    raw, calls = _paged_raw([_paged(_page(1, 2)), _paged(_page(3, 2)), _paged([])])
    assert raw["total_certs"] == 4
    assert calls == [{}, {"after": "2"}, {"after": "4"}]
    assert raw["partial"] is False


def test_one_page_then_an_empty_page_is_the_whole_list():
    raw, calls = _paged_raw([_paged(_page(1, 2)), _paged([])])
    assert len(calls) == 2
    assert raw["total_certs"] == 2
    assert raw["partial"] is False


def test_a_page_with_rows_is_never_taken_as_the_last_one():
    # A response object with no Link header used to end the reads after
    # page one and report that page as the whole inventory.
    raw, calls = _paged_raw([_paged(_page(1, 2)), _paged(_page(3, 2)),
                             _paged(_page(5, 2)), _paged([])])
    assert len(calls) == 3
    assert raw["total_certs"] == 6
    assert raw["partial"] is True
    card = result_transformer.transform_ct(raw, D)
    note = next(d["text"] for d in card["details"] if "first 6 certificates found" in d["text"])
    assert "stopped before the end of the list" in note
    assert "expiry was not judged" in note
    assert card["pill_label"].endswith("+ certs")


def test_an_empty_first_page_is_no_certificates():
    raw, calls = _paged_raw([_paged([])])
    assert len(calls) == 1
    assert raw["total_certs"] == 0
    assert raw["partial"] is False


def test_the_budget_running_out_marks_the_list_partial():
    clock = iter([0.0, 0.0, audit_engine.CT_SPOTTER_BUDGET_S + 1])
    with patch("audit_engine.time.monotonic", lambda: next(clock, 999.0)):
        raw, calls = _paged_raw([_paged(_page(1, 2)), _paged([])])
    assert len(calls) == 1
    assert raw["partial"] is True


def test_a_failed_later_page_keeps_the_first_and_marks_partial():
    raw, calls = _paged_raw([_paged(_page(1, 2)), _Resp(429, {})])
    assert raw["total_certs"] == 2
    assert raw["partial"] is True
    assert raw["source"] == "Cert Spotter"
