"""The page's normalizeDomain and the server's normalize_domain agree.

The server cuts the path, query and fragment before looking for an "@", so a
pasted contact-page URL audits the site's domain. The page split on "@"
first, so https://example.com/contact?to=a@example.net audited example.net,
and the address bar and share link carried it. It also stripped only one
trailing dot, refusing "example.com.." that the API accepts.

Runs app.js's own function in headless Chromium the way
tests/test_report_edges.py does; skips where Chromium is not installed, and
CI installs it.
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import test_ui_consistency_a11y as ui  # noqa: E402
from config import DOMAIN_PATTERN  # noqa: E402
from dns_tools import normalize_domain  # noqa: E402

browser = ui.browser

CASES = [
    ("https://example.com/contact?to=a@example.net", "example.com"),
    ("example.com/?u=x@evil.test", "example.com"),
    ("https://example.com#me@other.org", "example.com"),
    ("example.com..", "example.com"),
    ("user@example.com", "example.com"),
    ("https://user@example.com/path", "example.com"),
    ("Example.COM.", "example.com"),
    ("example.com:443/x", "example.com"),
]


@pytest.fixture(scope="module")
def js(browser):
    ctx, page, errors = ui._page(browser, "dark", 1280)
    yield page
    ctx.close()


@pytest.mark.parametrize("typed,expected", CASES)
def test_the_server_normalizes_to_the_site_domain(typed, expected):
    assert normalize_domain(typed) == expected


@pytest.mark.parametrize("typed,expected", CASES)
def test_the_page_and_the_server_agree(js, typed, expected):
    got = js.evaluate("""v => {
        const n = normalizeDomain(v);
        return {n, valid: !!n && DOMAIN_RE.test(n)};
    }""", typed)
    assert got["n"] == normalize_domain(typed) == expected, typed
    assert got["valid"] == bool(DOMAIN_PATTERN.match(expected)), typed
