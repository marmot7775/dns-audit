"""Domain-specs that name no domain, and macros that belong only in exp text.

RFC 7208 section 7.1: domain-end needs a toplabel, so "." is no domain, and
an include or redirect of it reads no SPF record, a PermError (sections 5.2
and 6.1). The same section allows the c, r and t macros only in the
explanation text exp= points at; pyspf raises PermError for them anywhere
else. All of these gave a green card.
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import audit_engine
import result_transformer
import spf_syntax
from conftest import FakeZone, fake_dns

DOMAIN = "spec.example.test"


def _card(spf):
    with fake_dns(FakeZone({DOMAIN: {"TXT": [spf]}})):
        raw = audit_engine._raw_check_spf(DOMAIN)
    return result_transformer.transform_spf(raw, has_mx=True)


@pytest.mark.parametrize("spf", [
    "v=spf1 redirect=.",
    "v=spf1 include:. -all",
    "v=spf1 ip4:192.0.2.1 redirect=..",
    "v=spf1 include:a..example.test -all",
])
def test_a_domain_spec_with_no_domain_fails(spf):
    assert _card(spf)["status"] == "fail"


@pytest.mark.parametrize("spf", [
    "v=spf1 a:%{c}.example.com -all",
    "v=spf1 include:%{r}.example.com -all",
    "v=spf1 exists:%{t}.example.com -all",
])
def test_exp_only_macros_outside_exp_fail(spf):
    card = _card(spf)
    assert card["status"] == "fail"


def test_exp_only_macros_are_named():
    err = spf_syntax.term_error("exists:%{t}.example.com")
    assert err and "t macro" in err
    assert spf_syntax.macro_string_error("%{c}.example.com", exp_text=True) is None


def test_ordinary_names_and_macros_still_pass():
    assert spf_syntax.term_error("include:_spf.example.com.") is None
    assert spf_syntax.term_error("exists:%{i}._spf.%{d}") is None
