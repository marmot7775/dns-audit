"""Change history reports what changed, and nothing else.

A record that was deleted is the most important change the history can
carry, so a type seen before and now absent is stored as a removal, but only
when the lookup completed. Hostname letter case and the order of answers are
not changes. A first audit says the domain is now tracked, and every change
names the card it belongs on.
"""
import os
import re

import pytest

import dns_snapshots
import result_transformer
from result_transformer import build_change_detection

DOMAIN = "t.test"
DMARC = f"v=DMARC1; p=reject; rua=mailto:dmarc@{DOMAIN}"
TLS_RPT = f"v=TLSRPTv1; rua=mailto:tls@{DOMAIN}"


@pytest.fixture(autouse=True)
def _temp_db(tmp_path, monkeypatch):
    monkeypatch.setattr(dns_snapshots, "_DB_PATH", str(tmp_path / "snapshots.db"))
    dns_snapshots._local.conn = None
    yield
    dns_snapshots._local.conn = None


def _zone(dmarc=DMARC, tls_rpt=TLS_RPT):
    zone = {
        DOMAIN: {"MX": [(10, f"mail.{DOMAIN}")], "NS": [f"ns1.{DOMAIN}", f"ns2.{DOMAIN}"],
                 "TXT": ["v=spf1 mx -all"]},
        f"mail.{DOMAIN}": {"A": ["192.0.2.1"]},
        f"ns1.{DOMAIN}": {"A": ["198.51.100.1"]},
        f"ns2.{DOMAIN}": {"A": ["203.0.113.1"]},
    }
    if dmarc:
        zone[f"_dmarc.{DOMAIN}"] = {"TXT": [dmarc]}
    if tls_rpt:
        zone[f"_smtp._tls.{DOMAIN}"] = {"TXT": [tls_rpt]}
    return zone


def _changes(result, record_type):
    return [c for c in result["change_detection"]["changes"] if c["record_type"] == record_type]


def _detect(domain=DOMAIN):
    return build_change_detection({}, dns_snapshots.get_all_history(domain))


# ---- a first audit ---------------------------------------------------------

def test_a_first_audit_says_the_domain_is_now_tracked(audit):
    first = audit(_zone(), DOMAIN)
    assert first["change_detection"] == {"status": "first_audit", "changes": []}
    second = audit(_zone(), DOMAIN)
    assert second["change_detection"]["status"] == "no_changes"


# ---- removed records -------------------------------------------------------

def test_a_deleted_record_is_reported_and_so_is_its_return(audit):
    audit(_zone(), DOMAIN)

    gone = audit(_zone(dmarc=None, tls_rpt=None), DOMAIN)
    assert gone["change_detection"]["status"] == "changes_found"
    dmarc = _changes(gone, "dmarc")
    assert len(dmarc) == 1
    assert dmarc[0]["old_value"] == DMARC
    assert "removed" in dmarc[0]["description"]
    assert dmarc[0]["is_improvement"] is False
    assert dmarc[0]["new_value"], "the row must not show an empty After line"
    assert len(_changes(gone, "tls-rpt")) == 1

    # Still gone: the removal is one change, not one per audit.
    again = audit(_zone(dmarc=None, tls_rpt=None), DOMAIN)
    assert len(_changes(again, "dmarc")) == 1

    back = audit(_zone(), DOMAIN)
    dmarc = _changes(back, "dmarc")
    assert len(dmarc) == 2
    assert dmarc[0]["new_value"] == DMARC and "removed" not in dmarc[0]["description"]


def test_a_record_never_seen_is_not_a_removal():
    dns_snapshots.store_audit_snapshots(DOMAIN, {
        "dmarc": {"record": None}, "tls_rpt": {"record": None}, "caa": {"records": []},
        "mx": {"records": []}, "dnssec": {"has_dnssec": False},
    })
    assert dns_snapshots.get_all_history(DOMAIN) == {}


@pytest.mark.parametrize("failed", [
    {"status": "unavailable", "unavailable_reason": "dns_lookup_failed"},
    {"lookup_failed": True},
    {"timed_out": True},
    {"error": "boom"},
])
def test_a_lookup_that_did_not_complete_is_not_a_removal(failed):
    dns_snapshots.store_audit_snapshots(DOMAIN, {"dmarc": {"record": DMARC}})
    dns_snapshots.store_audit_snapshots(DOMAIN, {"dmarc": dict(failed, record=None)})
    assert _detect()["status"] == "no_changes"


def test_a_check_that_did_not_run_is_not_a_removal():
    dns_snapshots.store_audit_snapshots(DOMAIN, {"dmarc": {"record": DMARC},
                                                 "tls_rpt": {"record": TLS_RPT}})
    # A scoped audit: TLS-RPT was not looked up at all.
    dns_snapshots.store_audit_snapshots(DOMAIN, {"dmarc": {"record": DMARC}})
    assert _detect()["status"] == "no_changes"


def test_a_record_that_no_longer_parses_is_not_called_removed():
    dns_snapshots.store_audit_snapshots(DOMAIN, {"dmarc": {"record": DMARC}})
    dns_snapshots.store_audit_snapshots(
        DOMAIN, {"dmarc": {"record": None, "malformed_record": "v=DMARC1 p=reject"}})
    assert not any("removed" in c["description"] for c in _detect()["changes"])


# ---- letter case and answer order -----------------------------------------

def test_hostname_letter_case_is_not_a_change():
    dns_snapshots.store_audit_snapshots(DOMAIN, {
        "mx": {"records": [f"10 mail.{DOMAIN}"]},
        "nameservers": {"nameservers": [{"hostname": f"ns1.{DOMAIN}"}, {"hostname": f"ns2.{DOMAIN}"}]},
        "dane": {"tlsa_records": [{"mx_host": f"mail.{DOMAIN}", "records": [{"raw": "3 1 1 ab"}]}]},
    })
    dns_snapshots.store_audit_snapshots(DOMAIN, {
        "mx": {"records": [f"10 MAIL.{DOMAIN}"]},
        "nameservers": {"nameservers": [{"hostname": "NS1.T.TEST"}, {"hostname": f"ns2.{DOMAIN}"}]},
        "dane": {"tlsa_records": [{"mx_host": f"MAIL.{DOMAIN}.", "records": [{"raw": "3 1 1 ab"}]}]},
    })
    assert _detect() == {"status": "no_changes", "changes": []}
    assert set(dns_snapshots.get_all_history(DOMAIN)) == {"mx", "nameservers", f"dane:mail.{DOMAIN}"}


def test_hostnames_stored_in_another_case_before_are_not_a_change():
    """Rows written before hostnames were lowercased are still in the table."""
    dns_snapshots.store_snapshot(DOMAIN, "mx", f"10 MAIL.{DOMAIN}")
    dns_snapshots.store_audit_snapshots(DOMAIN, {"mx": {"records": [f"10 mail.{DOMAIN}"]}})
    assert _detect()["status"] == "no_changes"


def test_a_txt_record_that_differs_only_in_case_is_still_a_change():
    """A DKIM key and a rua local part are case sensitive."""
    dns_snapshots.store_audit_snapshots(DOMAIN, {"tls_rpt": {"record": TLS_RPT}})
    dns_snapshots.store_audit_snapshots(DOMAIN, {"tls_rpt": {"record": TLS_RPT.replace("tls@", "TLS@")}})
    assert _detect()["status"] == "changes_found"


def test_the_order_of_several_records_is_not_a_change(audit):
    a = f"v=TLSRPTv1; rua=mailto:a@{DOMAIN}"
    b = f"v=TLSRPTv1; rua=mailto:b@{DOMAIN}"
    for order in ([a, b], [b, a], [a, b]):
        zone = _zone(tls_rpt=None)
        zone[f"_smtp._tls.{DOMAIN}"] = {"TXT": order}
        result = audit(zone, DOMAIN)
    assert _changes(result, "tls-rpt") == []
    stored = dns_snapshots.get_all_history(DOMAIN)["tls-rpt"]
    assert len(stored) == 1
    assert a in stored[0]["record_value"] and b in stored[0]["record_value"]


def test_several_dmarc_or_spf_records_are_stored_together():
    for order in (["v=DMARC1; p=none", "v=DMARC1; p=reject"], ["v=DMARC1; p=reject", "v=DMARC1; p=none"]):
        dns_snapshots.store_audit_snapshots(DOMAIN, {
            "dmarc": {"record": order[0], "multiple_records": order},
            "spf": {"record": None, "multiple_records": [f"v=spf1 {m} -all" for m in order]},
        })
    history = dns_snapshots.get_all_history(DOMAIN)
    assert len(history["dmarc"]) == 1 and len(history["spf"]) == 1
    assert "p=none" in history["dmarc"][0]["record_value"]
    assert "p=reject" in history["dmarc"][0]["record_value"]


# ---- every change lands on a card -----------------------------------------

def test_every_change_names_the_card_it_belongs_on():
    names = set(re.findall(r'"name": "([^"]+)"', open(result_transformer.__file__).read()))
    history = {}
    for rt in list(result_transformer._RECORD_TYPE_LABELS) + ["dkim:s1", f"dane:mail.{DOMAIN}"]:
        history[rt] = [
            {"record_value": "new", "record_hash": "2", "timestamp": "2026-01-02 00:00:00"},
            {"record_value": "old", "record_hash": "1", "timestamp": "2026-01-01 00:00:00"},
        ]
    changes = build_change_detection({}, history)["changes"]
    assert len(changes) == len(history)
    for change in changes:
        assert change["card"] in names, change
    by_type = {c["record_type"]: c["card"] for c in changes}
    assert by_type["mx"] == "MX Records"
    assert by_type["dkim:s1"] == "DKIM"
    assert by_type[f"dane:mail.{DOMAIN}"] == "DANE"


def test_the_page_places_changes_by_the_card_the_server_names():
    js = open(os.path.join(os.path.dirname(result_transformer.__file__), "static", "app.js")).read()
    block = js[js.index("// Attach change detection history to each check card"):]
    block = block[:block.index("// Attach consistency findings")]
    assert "c.card === check.name" in block
    assert "startsWith(checkName)" not in block
