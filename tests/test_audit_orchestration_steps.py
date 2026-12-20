"""The steps run_full_audit is built from, each tested on its own.

These were inline in run_full_audit and could only be reached by running a
whole audit. As functions they take plain dicts, so each rule gets a direct
test with no DNS behind it.
"""
import os
import sys
import time

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import audit_engine
from audit_engine import _AlignmentFacts


def _facts(**overrides):
    base = dict(policy="reject", adkim="r", aspf="r", has_spf=True,
                has_live_dkim=True, has_usable_dkim=True, selector_not_found=False)
    base.update(overrides)
    return _AlignmentFacts(**base)


def _types(findings):
    return [f["type"] for f in findings]


# --- DMARC alignment cross-check ---

def test_a_domain_with_spf_and_dkim_has_no_alignment_findings():
    assert audit_engine._alignment_findings(_facts()) == []


def test_enforcement_with_neither_method_is_the_only_finding_and_an_error():
    findings = audit_engine._alignment_findings(
        _facts(has_spf=False, has_live_dkim=False, has_usable_dkim=False,
               selector_not_found=True, adkim="s", aspf="s"))
    assert _types(findings) == ["error"]
    assert "rejected" in findings[0]["text"]


def test_quarantine_with_neither_method_says_spam_not_rejected():
    findings = audit_engine._alignment_findings(
        _facts(policy="quarantine", has_spf=False, has_live_dkim=False,
               has_usable_dkim=False, selector_not_found=True))
    assert "sent to spam" in findings[0]["text"]


def test_probing_that_finds_no_key_does_not_claim_dkim_is_absent():
    """Unconfirmed is not absent: the advice keeps its true half only."""
    facts = _facts(has_live_dkim=False, has_usable_dkim=False)
    assert facts.dkim_unconfirmed and not facts.dkim_confirmed_absent
    findings = audit_engine._alignment_findings(facts)
    assert _types(findings) == ["info"]
    assert findings[0]["xc"] == "spf_only_path"
    assert "relies solely" not in findings[0]["text"]


def test_a_named_selector_that_is_not_found_confirms_dkim_is_absent():
    findings = audit_engine._alignment_findings(
        _facts(has_live_dkim=False, has_usable_dkim=False, selector_not_found=True))
    assert _types(findings) == ["info"]
    assert "relies solely on SPF (no DKIM detected)" in findings[0]["text"]


def test_a_live_key_no_receiver_can_use_counts_as_no_dkim_path():
    facts = _facts(has_usable_dkim=False)
    assert facts.dkim_confirmed_absent
    assert "no usable DKIM key" in audit_engine._alignment_findings(facts)[0]["text"]


def test_strict_dkim_alignment_without_a_key_warns_and_skips_the_single_path_note():
    findings = audit_engine._alignment_findings(
        _facts(adkim="s", has_live_dkim=False, has_usable_dkim=False, selector_not_found=True))
    assert _types(findings) == ["warning"]
    assert "adkim=s" in findings[0]["text"]


def test_strict_spf_alignment_without_spf_warns_once():
    findings = audit_engine._alignment_findings(_facts(aspf="s", has_spf=False))
    assert _types(findings) == ["warning"]
    assert "aspf=s" in findings[0]["text"]


def test_dkim_only_enforcement_warns():
    findings = audit_engine._alignment_findings(_facts(has_spf=False))
    assert _types(findings) == ["warning"]
    assert "relies solely on DKIM" in findings[0]["text"]


def test_p_none_is_not_enforcement():
    assert audit_engine._alignment_findings(_facts(policy="none", has_spf=False)) == []


def _raw(**dmarc):
    return {
        "dmarc": {"record": "v=DMARC1; p=reject", "policy": "reject", **dmarc},
        "spf": {"record": "v=spf1 include:_spf.example.net -all"},
        "dkim": {"found_selectors": [], "selector_not_found": "s1"},
    }


@pytest.mark.parametrize("status, expected", [("pass", "warn"), ("warn", "warn"), ("fail", "fail")])
def test_a_warning_finding_never_raises_a_grade_and_never_lowers_a_fail(status, expected):
    card = {"name": "DMARC", "status": status, "details": [], "graded_for_scope": "x"}
    audit_engine._crosscheck_dmarc_alignment([card], _raw(adkim="s"), None)
    assert card["status"] == expected
    assert _types(card["details"]) == ["warning"]
    # The scope's grade is cleared only when the status actually moved.
    assert card["graded_for_scope"] == (None if status == "pass" else "x")


def test_an_info_finding_leaves_the_grade_alone():
    card = {"name": "DMARC", "status": "pass", "details": []}
    audit_engine._crosscheck_dmarc_alignment([card], _raw(), None)
    assert card["status"] == "pass"
    assert _types(card["details"]) == ["info"]


def test_no_crosscheck_when_the_spf_lookup_did_not_complete():
    raw = _raw(adkim="s")
    raw["spf"] = {"status": "unavailable"}
    assert audit_engine._alignment_facts(raw, None) is None


def test_no_crosscheck_on_a_domain_that_sends_no_mail():
    raw = _raw(adkim="s")
    raw["spf"] = {"record": "v=spf1 -all"}
    assert audit_engine._alignment_facts(raw, None) is None


def test_an_inherited_policy_uses_relaxed_alignment_whatever_the_parent_says():
    raw = _raw(adkim="s", aspf="s")
    raw["dmarc"]["record"] = None
    walk = {"policy_source": "example.com", "is_subdomain": True, "effective_policy": "Quarantine"}
    facts = audit_engine._alignment_facts(raw, walk)
    assert (facts.policy, facts.adkim, facts.aspf) == ("quarantine", "r", "r")


def test_no_record_and_nothing_inherited_means_no_crosscheck():
    raw = _raw()
    raw["dmarc"]["record"] = None
    assert audit_engine._alignment_facts(raw, {"is_subdomain": True}) is None


# --- DMARC report source ---

def test_a_domain_with_its_own_record_is_its_own_report_source():
    raw = {"record": "v=DMARC1; p=none; rua=mailto:a@example.com", "rua": "mailto:a@example.com"}
    assert audit_engine._report_source(raw) == (raw, None)


def test_an_inherited_record_reports_for_the_domain_the_policy_came_from():
    raw = {"record": None, "inherited_from": "example.com",
           "inherited_record": "v=DMARC1; p=reject; RUA = mailto:a@example.net; rua=mailto:second@x.test"}
    source, owner = audit_engine._report_source(raw)
    assert owner == "example.com"
    # First value wins for a repeated tag, and ruf is absent rather than empty.
    assert source == {"rua": "mailto:a@example.net", "ruf": None}


def test_no_report_addresses_means_no_authorization_check(monkeypatch):
    monkeypatch.setattr(audit_engine, "_run_with_timeout",
                        lambda *a, **k: pytest.fail("no lookup expected"))
    raw = {"record": "v=DMARC1; p=reject", "issues": []}
    assert audit_engine._attach_report_authorization(raw, "example.com", None) is None


def test_a_failed_authorization_check_is_marked_indeterminate(monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("resolver down")
    monkeypatch.setattr(audit_engine, "_run_with_timeout", boom)
    raw = {"record": "v=DMARC1; p=reject; rua=mailto:a@b.test", "rua": "mailto:a@b.test", "issues": []}
    assert audit_engine._attach_report_authorization(raw, "example.com", None) is None
    assert raw["report_auth_indeterminate"] is True


# --- Defensive domains ---

def _cards(*names, status="fail"):
    return [{"name": n, "status": status, "fix": "do it", "fix_records": [1]} for n in names]


def test_a_defensive_domain_that_still_receives_keeps_its_inbound_verdicts():
    cards = _cards("MTA-STS", "TLS-RPT", "DANE", "BIMI", "DKIM", "SPF")
    audit_engine._waive_mail_cards_on_defensive_domain(
        cards, receives_no_mail=False, sends_no_mail=True)
    by_name = {c["name"]: c for c in cards}
    assert [by_name[n]["status"] for n in ("MTA-STS", "TLS-RPT", "DANE", "SPF")] == ["fail"] * 4
    # DKIM is essential, so its waiver is a pass; optional BIMI is absent.
    assert by_name["DKIM"]["status"] == "pass"
    assert by_name["BIMI"]["status"] == "absent"
    assert by_name["DKIM"]["fix"] is None and by_name["DKIM"]["fix_records"] is None


def test_a_waiver_never_touches_a_card_that_already_passes():
    cards = _cards("DKIM", status="pass")
    audit_engine._waive_mail_cards_on_defensive_domain(
        cards, receives_no_mail=True, sends_no_mail=True)
    assert cards[0]["fix"] == "do it"


def test_absent_cards_lose_warning_icons_and_keep_error_rows():
    cards = [
        {"status": "absent", "details": [{"type": "warning"}, {"type": "error"}]},
        {"status": "warn", "details": [{"type": "warning"}]},
        {"status": "absent"},
    ]
    audit_engine._soften_warnings_on_absent_cards(cards)
    assert [d["type"] for d in cards[0]["details"]] == ["info", "error"]
    assert cards[1]["details"][0]["type"] == "warning"


# --- Sender map run ---

class _Pool:
    def __init__(self):
        self.submitted = []

    def submit(self, fn, *args):
        self.submitted.append((fn, args))
        return self


def test_the_sender_map_starts_once(monkeypatch):
    pool = _Pool()
    monkeypatch.setattr(audit_engine, "_shared_executor", pool)
    run = audit_engine._SenderMapRun("example.com", None, in_scope=True)
    run.start(None)
    run.start({"found_selectors": []})
    assert len(pool.submitted) == 1
    assert pool.submitted[0][1] == ("example.com", audit_engine.SENDER_MAP_BUDGET)


@pytest.mark.parametrize("deadline, in_scope, raw_dkim", [
    (None, False, None),                                      # no email check in scope
    (None, True, {"stopped_reason": "queries_dropped"}),      # the zone stopped answering
    ("past", True, None),                                     # no time left
])
def test_the_sender_map_does_not_start(monkeypatch, deadline, in_scope, raw_dkim):
    pool = _Pool()
    monkeypatch.setattr(audit_engine, "_shared_executor", pool)
    if deadline == "past":
        deadline = time.monotonic() - 1
    run = audit_engine._SenderMapRun("example.com", deadline, in_scope)
    run.start(raw_dkim)
    assert pool.submitted == []
    assert run.result() is None


def test_the_sender_map_budget_is_capped_by_the_deadline(monkeypatch):
    pool = _Pool()
    monkeypatch.setattr(audit_engine, "_shared_executor", pool)
    audit_engine._SenderMapRun("example.com", time.monotonic() + 2, True).start(None)
    assert 0 < pool.submitted[0][1][1] <= 2


# --- Closing steps ---

def test_default_pills_fill_only_the_cards_without_one():
    cards = [{"status": "pass"}, {"status": "unavailable"}, {"status": "warn", "pill_label": "Own"},
             {"status": "odd"}]
    audit_engine._fill_default_pills(cards)
    assert [c["pill_label"] for c in cards] == [audit_engine.PILL_PASS, "Not checked", "Own", "odd"]


def test_advisories():
    assert audit_engine._build_advisories("example.com", []) == []
    assert audit_engine._build_advisories("www.com", []) == []
    www = audit_engine._build_advisories("www.example.com", ["SPF: timed out"])
    assert [a["title"] for a in www] == ["Auditing www subdomain", "Incomplete results"]
    assert "use example.com" in www[0]["message"]


def test_a_dnssec_check_that_did_not_finish_is_never_read_as_unsigned():
    stub = audit_engine._dnssec_not_established("example.com", timed_out=True)
    assert stub["lookup_failed"] is True and stub["timed_out"] is True
    assert stub["chain_valid"] is None


def test_checks_that_never_ran_get_a_card_and_checks_that_did_are_left_alone():
    cards = [{"name": "DMARC", "status": "pass"}]
    audit_engine._add_cards_for_checks_never_run(cards, "example.com", {"dmarc", "spf", "dkim"})
    assert [c["name"] for c in cards] == ["DMARC", "SPF", "DKIM"]
    assert {c["status"] for c in cards[1:]} == {"unavailable"}


# --- SPF card vendor notes ---

def test_receiving_and_signing_notes_agree_in_number():
    gaps = audit_engine._SpfVendorGaps(
        receiving_vendors=["Proofpoint"], receiving_includes=["include:a.test"],
        signing_vendors=["Klaviyo", "Mailchimp"],
        signing_includes=["include:b.test", "include:c.test"])
    note = audit_engine._conditional_include_notes(gaps)
    receiving, signing = note.split("<br><br>")
    assert "If this service also sends your mail, its include" in receiving
    assert "these services sign" in signing and "they send" in signing
    assert audit_engine._conditional_include_notes(audit_engine._SpfVendorGaps()) == ""


def test_the_spf_card_is_left_alone_when_the_spf_lookup_did_not_complete():
    card = {"name": "SPF", "fix": "original"}
    audit_engine._add_vendor_hints_to_spf_card(
        [card], {"status": "unavailable"}, [{"name": "Google Workspace"}], "example.com", None)
    assert card == {"name": "SPF", "fix": "original"}


def test_prepend_fix_keeps_the_cards_own_fix_below_the_note():
    card = {"fix": "own"}
    audit_engine._prepend_fix(card, "note")
    assert card["fix"] == "note<br><br>own"
    bare = {}
    audit_engine._prepend_fix(bare, "note")
    assert bare["fix"] == "note"
