"""The step check never confirms a record the card fails, and counts records
the way receivers do.

A DMARC record with non-breaking spaces between its tags fails the card (RFC
9989 section 4.8 allows only WSP there), but parse_tags strips U+00A0 like a
space, so the step check said "published and matches" against the unchanged
zone. And a record receivers discard (v=dmarc1, v=DMARC10) beside the real
one was counted as a second DMARC record, "not yet", while the card passed.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import step_check
from test_staged_dmarc_path import DM, DOMAIN, WANT, FakeResolver, _txt


def test_non_breaking_spaces_are_not_a_match():
    published = WANT.replace("; ", ";\u00a0")
    res = step_check.check(DOMAIN, DM, "TXT", WANT,
                           resolver=FakeResolver({(DM, "TXT"): _txt(published)}))
    assert res["state"] == "not_yet"


def test_a_tab_between_tags_still_matches():
    published = WANT.replace("; ", ";\t")
    res = step_check.check(DOMAIN, DM, "TXT", WANT,
                           resolver=FakeResolver({(DM, "TXT"): _txt(published)}))
    assert res["state"] == "live"


def test_a_discarded_record_is_not_a_second_dmarc_record():
    for stray in ("v=dmarc1; p=none", "v=DMARC10; p=none"):
        res = step_check.check(DOMAIN, DM, "TXT", WANT,
                               resolver=FakeResolver({(DM, "TXT"): _txt(WANT, stray)}))
        assert res["state"] == "live", (stray, res)
