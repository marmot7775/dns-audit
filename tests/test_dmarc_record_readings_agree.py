"""Every surface reads a DMARC record the way the DMARC card does.

A record with a character receivers cannot parse, a stray second record, a
report URI ending in a slash, an rua with no mailbox in it, a duplicated tag,
mixed-case policy words, t=y, and pct below 100 each had one surface reading
the record differently from the card.
"""
import pytest

import plan_records
import step_check
from conftest import FakeZone

D = "t.test"
NBSP = " "


def _zone(dmarc):
    return FakeZone({
        D: {"NS": [f"ns1.{D}", f"ns2.{D}"], "A": ["192.0.2.9"],
            "TXT": ["v=spf1 mx -all"], "MX": [(10, f"mail.{D}")]},
        f"mail.{D}": {"A": ["203.0.113.11"]},
        f"ns1.{D}": {"A": ["203.0.113.21"]}, f"ns2.{D}": {"A": ["203.0.113.22"]},
        f"_dmarc.{D}": {"TXT": dmarc if isinstance(dmarc, list) else [dmarc]},
    })


def _card(res):
    return next(c for c in res["checks"] if c["name"] == "DMARC")


def _rows(res):
    return [i for i in res["security_roadmap"]["items"] if i.get("protocol") == "DMARC"]


def _values(res):
    return [r.get("value") for i in _rows(res) for r in i.get("records") or []]


def _surface(res):
    card = _card(res)
    return (card.get("tag_breakdown") or {}).get("attack_surface") or card.get("attack_surface")


def _steps(res):
    return [e for e in (res["security_roadmap"].get("change_set") or {}).get("entries", [])
            if "_dmarc" in e.get("host", "")]


# --- a character receivers cannot parse -----------------------------------

def test_a_non_breaking_space_fails_the_card_and_is_named(audit):
    res = audit(_zone(f"v=DMARC1;{NBSP}p=reject;{NBSP}rua=mailto:d@t.test"), D)
    card = _card(res)
    assert card["status"] == "fail"
    text = " ".join(d["text"] for d in card["details"])
    assert "non-breaking space" in text and "U+00A0" in text
    assert card["fix"].endswith("v=DMARC1; p=reject; rua=mailto:d@t.test")


def test_nothing_calls_that_record_protected(audit):
    res = audit(_zone(f"v=DMARC1;{NBSP}p=reject;{NBSP}rua=mailto:d@t.test"), D)
    assert res["executive_summary"]["spoofing_protection"]["color"] == "red"
    assert _surface(res)["overall"]["color"] == "red"
    assert "DMARC is enforcing" not in res["resilience"]["summary"]


def test_its_only_plan_row_is_the_repair(audit):
    res = audit(_zone(f"v=DMARC1;{NBSP}p=reject;{NBSP}rua=mailto:d@t.test"), D)
    [row] = _rows(res)
    assert row["priority"] == "critical"
    assert _values(res) == ["v=DMARC1; p=reject; rua=mailto:d@t.test"]


def test_an_ordinary_record_is_untouched(audit):
    res = audit(_zone("v=DMARC1;\tp=reject;  rua=mailto:d@t.test"), D)
    assert _card(res)["status"] == "pass"


# --- a stray v=dmarc1 beside a valid record --------------------------------

def test_a_lowercase_record_beside_a_valid_one_does_not_fail_the_card(audit):
    res = audit(_zone(["v=dmarc1; p=none", "v=DMARC1; p=reject; rua=mailto:d@t.test"]), D)
    card = _card(res)
    assert card["status"] == "pass"
    assert "v=dmarc1" in card["fix"]


def test_a_lowercase_record_alone_still_fails(audit):
    assert _card(audit(_zone("v=dmarc1; p=reject"), D))["status"] == "fail"


# --- a report URI that ends in a slash --------------------------------------

def test_a_uri_ending_in_a_slash_is_not_a_separator_error(audit):
    res = audit(_zone("v=DMARC1; p=reject; rua=mailto:d@t.test,https://r.t.test/; fo=1"), D)
    card = _card(res)
    assert card["status"] == "pass"
    assert "mailto:https" not in str(card)


def test_slashes_between_tags_are_still_an_error(audit):
    assert _card(audit(_zone("v=DMARC1/; p=none/;"), D))["status"] == "fail"


# --- rua with no mailbox in it ----------------------------------------------

@pytest.mark.parametrize("rua", ["mailto:", "https://vendor.test/r"])
def test_an_rua_with_no_mailbox_is_not_working_reporting(audit, rua):
    res = audit(_zone(f"v=DMARC1; p=none; rua={rua}"), D, scope="deliverability")
    card = _card(res)
    assert card["status"] == "warn"
    assert "Give rua a working address" in card["fix"]
    report = next(v for v in _surface(res)["vectors"] if v["name"] == "Reporting Intelligence")
    assert report["status"] != "protected"


def test_a_real_rua_still_passes_inbox_readiness(audit):
    res = audit(_zone("v=DMARC1; p=none; rua=mailto:d@t.test"), D, scope="deliverability")
    assert _card(res)["status"] == "pass"


def test_the_staged_path_does_not_count_an_empty_mailto():
    import staged_path
    assert not staged_path._usable_rua("v=DMARC1; p=none; rua=mailto:")
    assert not staged_path._usable_rua("v=DMARC1; p=none; rua=https://vendor.test/r")
    assert staged_path._usable_rua("v=DMARC1; p=none; rua=mailto:d@t.test")


# --- a duplicated tag --------------------------------------------------------

def test_a_duplicated_p_is_read_the_same_everywhere(audit):
    res = audit(_zone("v=DMARC1; p=reject; p=none; rua=mailto:d@t.test"), D)
    assert _card(res)["status"] == "fail"
    assert res["executive_summary"]["spoofing_protection"]["color"] == "red"
    assert "DMARC is enforcing" not in res["resilience"]["summary"]
    [row] = _rows(res)
    assert _values(res) == ["v=DMARC1; p=reject; rua=mailto:d@t.test"]
    assert all("p=none" not in (v or "") for v in _values(res))


def test_repair_keeps_the_first_value_and_leaves_clean_records_alone():
    assert plan_records.dmarc_repair("v=DMARC1; p=reject; p=none") == "v=DMARC1; p=reject"
    assert plan_records.dmarc_repair("v=DMARC1; p=reject") is None
    assert plan_records.dmarc_repair("p=reject; p=none") is None


# --- policy words in any case -------------------------------------------------

def test_uppercase_sp_and_np_read_as_lowercase(audit):
    upper = audit(_zone("v=DMARC1; p=reject; sp=Reject; np=REJECT; rua=mailto:d@t.test"), D)
    lower = audit(_zone("v=DMARC1; p=reject; sp=reject; np=reject; rua=mailto:d@t.test"), D)
    assert _surface(upper)["overall"]["label"] == _surface(lower)["overall"]["label"] == "Low Risk"
    assert (upper["executive_summary"]["spoofing_protection"]["label"]
            == lower["executive_summary"]["spoofing_protection"]["label"])


def test_the_tree_walk_lowercases_policy_words():
    import dmarc_tree_walk
    tags = dmarc_tree_walk._parse_dmarc_tags("v=DMARC1; p=Reject; sp=REJECT; rua=mailto:D@T.test")
    assert tags["p"] == "reject" and tags["sp"] == "reject"
    assert tags["rua"] == "mailto:D@T.test"


# --- t=y ----------------------------------------------------------------------

def test_t_y_lowers_the_attack_surface_as_it_lowers_the_tile(audit):
    res = audit(_zone("v=DMARC1; p=reject; t=y; rua=mailto:d@t.test"), D)
    surface = _surface(res)
    assert surface["overall"]["label"] != "Low Risk"
    direct = next(v for v in surface["vectors"] if v["name"] == "Direct Domain Spoofing")
    assert direct["status"] == "partial" and "t=y" in direct["detail"]


def test_quarantine_with_t_y_gets_a_row_that_removes_it(audit):
    res = audit(_zone("v=DMARC1; p=quarantine; t=y; rua=mailto:d@t.test"), D)
    row = next(i for i in _rows(res) if i["action"] == "Remove t=y so p=quarantine applies")
    assert [r["value"] for r in row["records"]] == ["v=DMARC1; p=quarantine; rua=mailto:d@t.test"]
    assert row["priority"] == "medium"


# --- steps that switch enforcement on ------------------------------------------

@pytest.mark.parametrize("record", [
    "v=DMARC1; p=quarantine; pct=0; rua=mailto:d@t.test",
    "v=DMARC1; p=reject; pct=5; rua=mailto:d@t.test",
    "v=DMARC1; p=reject; t=y; rua=mailto:d@t.test",
])
def test_removing_pct_or_t_y_is_an_enforcing_step_with_a_hold(audit, record):
    steps = _steps(audit(_zone(record), D))
    assert steps and all(e.get("enforcing") and e.get("hold") for e in steps)


def test_effective_levels():
    assert plan_records.makes_enforcing("v=DMARC1; p=reject; pct=5", "v=DMARC1; p=reject")
    assert plan_records.makes_enforcing("v=DMARC1; p=quarantine; t=y", "v=DMARC1; p=quarantine")
    assert not plan_records.makes_enforcing("v=DMARC1; p=reject; pct=100", "v=DMARC1; p=reject")
    assert not plan_records.makes_enforcing("v=DMARC1; p=reject", "v=DMARC1; p=reject; np=reject")


# --- the step check ------------------------------------------------------------

@pytest.mark.parametrize("found", ["v=dmarc1; p=reject", "V=dmarc1; p=reject",
                                   "v=DMARC1; p=reject; p=none"])
def test_the_step_check_does_not_confirm_a_record_the_audit_fails(found):
    assert not step_check.values_match("v=DMARC1; p=reject", found)


def test_the_step_check_reads_the_tag_name_v_case_insensitively():
    # RFC 9989 section 4.8: only the value DMARC1 is case sensitive (#460).
    assert step_check.values_match("v=DMARC1; p=reject", "V=DMARC1; p=reject")


def test_the_step_check_still_reads_policy_words_loosely():
    assert step_check.values_match("v=DMARC1; p=reject", "v=DMARC1;p=Reject")


def test_partial_quarantine_increase_is_enforcing():
    assert plan_records.makes_enforcing(
        "v=DMARC1; p=quarantine; sp=none; pct=50",
        "v=DMARC1; p=quarantine; sp=quarantine; pct=50")
    assert not plan_records.makes_enforcing(
        "v=DMARC1; p=quarantine; sp=none; pct=50",
        "v=DMARC1; p=quarantine; sp=none; pct=50; rua=mailto:d@t.test")


def test_pct_removal_held_when_t_dominates():
    assert plan_records.makes_enforcing(
        "v=DMARC1; p=none; sp=reject; t=y; pct=5",
        "v=DMARC1; p=none; sp=reject; t=y")
