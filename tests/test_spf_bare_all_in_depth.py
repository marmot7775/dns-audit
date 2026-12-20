"""A bare all is +all in the SPF in depth panel and the PDF, as on the card.

RFC 7208 section 4.6.2: a mechanism with no qualifier has the default "+",
so "v=spf1 ip4:192.0.2.1 all" authorizes every server. The panel said "No
all mechanism found. Implicit default is ?all" and left out the critical
"Open SPF (+all)" item.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import result_transformer


def _deep(record):
    return result_transformer._build_spf_deep_analysis({"record": record, "lookup_count": 0})


def test_bare_all_is_reported_as_open():
    deep = _deep("v=spf1 ip4:192.0.2.1 all ip4:192.0.2.2")
    assert deep["all_mechanism"] == "all"
    assert deep["all_severity"] == "critical"
    assert "No all mechanism" not in deep["all_explanation"]
    assert any(m["title"] == "Open SPF (+all)" for m in deep["misconfigs"])
    # Nothing after the all is evaluated, so nothing after it is listed.
    assert [m["raw"] for m in deep["mechanisms"]] == ["ip4:192.0.2.1"]


def test_qualified_all_is_unchanged():
    assert _deep("v=spf1 ip4:192.0.2.1 -all")["all_mechanism"] == "-all"
    assert _deep("v=spf1 ip4:192.0.2.1 ~all")["all_severity"] == "info"
