"""The record that applies, and where its reports go.

A subdomain under records at two levels, a subdomain publishing two records,
an invalid sp or np, psd=y on an ordinary domain, inherited alignment modes
and four misreadings of report destinations.
"""
import pytest

import plan_records
from conftest import FakeZone

D = "t.test"
VENDOR = {"vendor.test": {"MX": [(10, "mx.vendor.test")]}}


def _zone(dmarc, extra=None):
    r = {
        D: {"NS": [f"ns1.{D}", f"ns2.{D}"], "A": ["192.0.2.9"],
            "TXT": ["v=spf1 mx -all"], "MX": [(10, f"mail.{D}")]},
        f"mail.{D}": {"A": ["203.0.113.11"]},
        f"ns1.{D}": {"A": ["203.0.113.21"]}, f"ns2.{D}": {"A": ["203.0.113.22"]},
        f"_dmarc.{D}": {"TXT": dmarc if isinstance(dmarc, list) else [dmarc]},
    }
    r.update(extra or {})
    return FakeZone(r)


def _mail_name(name):
    return {name: {"MX": [(10, f"mail.{D}")], "TXT": ["v=spf1 mx -all"], "A": ["192.0.2.8"]}}


def _card(res):
    return next(c for c in res["checks"] if c["name"] == "DMARC")


def _rows(res):
    return [i for i in res["security_roadmap"]["items"] if i.get("protocol") == "DMARC"]


def _text(card):
    return " ".join(d["text"] for d in card["details"])


# --- report destinations -----------------------------------------------------

def test_a_query_on_the_mailto_is_not_part_of_the_host(audit):
    res = audit(_zone("v=DMARC1; p=reject; rua=mailto:d@t.test?subject=dmarc"), D)
    card = _card(res)
    assert card["status"] == "pass"
    assert "?subject" not in str(res.get("report_chain")) + _text(card)
    assert not any("authorize" in i["action"] for i in _rows(res))


def test_only_ruf_unauthorized_does_not_say_the_reports_are_dropped(audit):
    res = audit(_zone("v=DMARC1; p=reject; rua=mailto:d@t.test; ruf=mailto:f@vendor.test",
                      VENDOR), D)
    assert "are dropped" not in res["executive_summary"]["headline"]
    assert _card(res)["status"] == "warn"


def test_rua_unauthorized_still_says_so(audit):
    res = audit(_zone("v=DMARC1; p=reject; rua=mailto:d@vendor.test", VENDOR), D)
    assert "are dropped" in res["executive_summary"]["headline"]


def test_an_authorization_record_that_redirects_elsewhere_does_not_authorize(audit):
    extra = {**VENDOR, "t.test._report._dmarc.vendor.test":
             {"TXT": ["v=DMARC1; rua=mailto:y@elsewhere.test"]}}
    card = _card(audit(_zone("v=DMARC1; p=reject; rua=mailto:d@vendor.test", extra), D))
    assert card["status"] == "warn"
    assert "elsewhere.test" in _text(card)
    assert "take the rua override out" in card["fix"]


def test_an_override_on_the_same_domain_authorizes(audit):
    extra = {**VENDOR, "t.test._report._dmarc.vendor.test":
             {"TXT": ["v=DMARC1; rua=mailto:y@vendor.test"]}}
    assert _card(audit(_zone("v=DMARC1; p=reject; rua=mailto:d@vendor.test", extra), D))[
        "status"] == "pass"


def test_a_report_host_that_does_not_exist_is_a_warning(audit):
    card = _card(audit(_zone("v=DMARC1; p=reject; rua=mailto:d@gone.t.test"), D))
    assert card["status"] == "warn"
    assert "gone.t.test does not exist" in _text(card)


# --- inherited alignment -----------------------------------------------------

def test_a_subdomain_reads_alignment_from_the_record_it_inherits(audit):
    res = audit(_zone("v=DMARC1; p=reject; adkim=s; aspf=s; rua=mailto:d@t.test",
                      _mail_name("m.t.test")), "m.t.test")
    ev = res["dmarc_eval"]
    assert ev["spf_alignment_mode"] == ev["dkim_alignment_mode"] == "strict"


def test_relaxed_stays_relaxed(audit):
    res = audit(_zone("v=DMARC1; p=reject; rua=mailto:d@t.test", _mail_name("m.t.test")),
                "m.t.test")
    assert res["dmarc_eval"]["spf_alignment_mode"] == "relaxed"


# --- two records on a subdomain -----------------------------------------------

def _two_records():
    return _zone("v=DMARC1; p=reject; rua=mailto:d@t.test",
                 {**_mail_name("m.t.test"),
                  "_dmarc.m.t.test": {"TXT": ["v=DMARC1; p=none", "v=DMARC1; p=quarantine"]}})


def test_two_records_on_a_subdomain_fail_and_name_the_inherited_policy(audit):
    res = audit(_two_records(), "m.t.test")
    card = _card(res)
    assert card["status"] == "fail" and card["pill_label"] == "Multiple records"
    assert "inherited reject from t.test applies" in card["verdict"]
    assert "inherited from t.test" in res["executive_summary"]["headline"]
    assert res["executive_summary"]["spoofing_protection"]["color"] == "green"
    assert "DMARC is enforcing" in res["resilience"]["summary"]


def test_the_plan_still_removes_the_duplicate_at_the_subdomain(audit):
    rows = _rows(audit(_two_records(), "m.t.test"))
    dup = next(i for i in rows if i["action"] == "Remove the duplicate DMARC record")
    assert dup["priority"] == "critical"
    assert all(r["host"] == "_dmarc.m.t.test" for r in dup.get("records") or [])


def test_two_records_on_an_apex_still_mean_no_policy(audit):
    res = audit(_zone(["v=DMARC1; p=none", "v=DMARC1; p=reject"]), D)
    assert "no DMARC policy applies" in _card(res)["verdict"]


# --- records at two ancestor levels --------------------------------------------

def test_the_card_shows_the_record_that_applies(audit):
    extra = {**_mail_name("a.b.t.test"), "b.t.test": {"A": ["192.0.2.7"]},
             "_dmarc.b.t.test": {"TXT": ["v=DMARC1; p=quarantine"]}}
    res = audit(_zone("v=DMARC1; p=none; rua=mailto:d@t.test", extra), "a.b.t.test")
    card = _card(res)
    assert card["record"] == "v=DMARC1; p=none; rua=mailto:d@t.test"
    values = [r.get("value") or "" for i in _rows(res) for r in i.get("records") or []]
    assert not any("REPLACE-WITH" in v for v in values)
    assert not any(i["action"].startswith("Add aggregate reporting") for i in _rows(res))


# --- an sp or np that is not a policy word --------------------------------------

def test_an_invalid_np_with_rua_reads_as_none_everywhere(audit):
    res = audit(_zone("v=DMARC1; p=reject; np=bogus; rua=mailto:d@t.test"), D)
    assert _card(res)["pill_label"] == "Recovery"
    assert res["executive_summary"]["spoofing_protection"]["color"] != "green"
    assert "DMARC is enforcing" not in res["resilience"]["summary"]
    row = next(i for i in _rows(res) if i["action"].startswith("Remove the invalid np=bogus"))
    assert row["priority"] == "high"
    assert [r["value"] for r in row["records"]] == ["v=DMARC1; p=reject; rua=mailto:d@t.test"]


def test_no_proposed_record_carries_the_invalid_tag(audit):
    for rec in ("v=DMARC1; p=reject; sp=bogus", "v=DMARC1; p=reject; sp=bogus; rua=mailto:d@t.test"):
        res = audit(_zone(rec), D)
        values = [r.get("value") or "" for i in _rows(res) for r in i.get("records") or []]
        assert values and not any("bogus" in v for v in values), rec
        assert "DMARC is enforcing" not in res["resilience"]["summary"]


def test_fixing_an_invalid_tag_is_an_enforcing_step():
    assert plan_records.makes_enforcing("v=DMARC1; p=reject; np=bogus; rua=mailto:d@t.test",
                                        "v=DMARC1; p=reject; rua=mailto:d@t.test")
    assert plan_records.dmarc_repair("v=DMARC1; p=reject; sp=bogus") == "v=DMARC1; p=reject"


# --- psd=y on an ordinary domain -------------------------------------------------

def test_psd_y_on_an_ordinary_domain_is_a_warning_about_alignment(audit):
    card = _card(audit(_zone("v=DMARC1; p=reject; psd=y; rua=mailto:d@t.test"), D))
    assert card["status"] == "warn"
    text = str(card)
    assert "lose policy inheritance" not in text and "do not inherit" not in text
    assert "organizational domain" in text


@pytest.mark.parametrize("psd", ["n", "u"])
def test_other_psd_values_pass(audit, psd):
    card = _card(audit(_zone(f"v=DMARC1; p=reject; psd={psd}; rua=mailto:d@t.test"), D))
    assert card["status"] == "pass"
