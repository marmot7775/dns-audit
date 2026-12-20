"""A DKIM selector typed for one domain is not sent with the next domain.

The results page hid the selector field (compact mode) and kept its value,
so every later audit from that page sent the old selector: the next domain's
DKIM card went red "Selector not found" for a selector nobody named for it.
A selector now belongs to the domain it was run with, a different domain
runs without it unless the reader types one for it, and while a selector is
in use the field stays on the results page where it can be read and changed.
"""
import copy
import json
from urllib.parse import parse_qs, urlparse

import test_ui_consistency_a11y as ui

_page = ui._page
browser = ui.browser
fixture_result = ui.fixture_result


def _open(browser, fixture_result, path="/", errors_for=()):
    ctx, page, errors = _page(browser, "dark", 390, path="/")
    seen = []

    def handler(route):
        q = {k: v[0] for k, v in parse_qs(urlparse(route.request.url).query).items()}
        seen.append(q)
        if q["domain"] in errors_for:
            msg = {"error": "Invalid DKIM selector"}
        else:
            result = copy.deepcopy(fixture_result)
            result["domain"] = q["domain"]
            msg = {"done": True, "result": result}
        route.fulfill(status=200, content_type="text/event-stream", body=f"data: {json.dumps(msg)}\n\n")

    page.route("**/api/audit/stream*", handler)
    if path != "/":
        page.goto("http://dns-audit.test" + path)
    return ctx, page, seen


def _audit(page, seen, domain):
    # Enter does nothing while the previous audit is still in flight.
    page.wait_for_function("!auditInFlight && !document.getElementById('audit-btn').hasAttribute('aria-disabled')")
    before = len(seen)
    page.fill("#domain-input", domain)
    page.press("#domain-input", "Enter")
    for _ in range(100):
        if len(seen) > before:
            break
        page.wait_for_timeout(50)
    assert len(seen) == before + 1, "one request per audit"
    page.wait_for_function("!auditInFlight")
    page.wait_for_function(f"new URLSearchParams(location.search).get('d') === '{domain}'")


def _first_with_selector(page, seen):
    page.click("#selector-toggle")
    page.fill("#selector-input", "selector1")
    _audit(page, seen, "one.test")


def test_another_domain_runs_without_the_first_domains_selector(browser, fixture_result):
    ctx, page, seen = _open(browser, fixture_result)
    try:
        _first_with_selector(page, seen)
        assert seen[-1].get("selector") == "selector1"
        _audit(page, seen, "two.test")
        assert "selector" not in seen[-1], seen[-1]
        assert "sel=" not in page.url
        assert page.input_value("#selector-input") == ""
        assert page.get_attribute("#selector-toggle", "aria-expanded") == "false"
    finally:
        ctx.close()


def test_the_selector_in_use_is_shown_on_the_results_page(browser, fixture_result):
    ctx, page, seen = _open(browser, fixture_result)
    try:
        _first_with_selector(page, seen)
        assert page.evaluate("document.querySelector('.audit-input-section').classList.contains('compact')")
        assert page.is_visible("#selector-input")
        assert page.input_value("#selector-input") == "selector1"
        assert page.evaluate("document.scrollingElement.scrollWidth") == 390
        # The same domain again is the same audit: it keeps its selector.
        _audit(page, seen, "one.test")
        assert seen[-1].get("selector") == "selector1"
        # With no selector in use the results page keeps the field tucked away.
        page.fill("#selector-input", "")
        _audit(page, seen, "one.test")
        assert "selector" not in seen[-1]
        assert not page.is_visible("#selector-input")
    finally:
        ctx.close()


def test_a_selector_typed_for_the_next_domain_is_used(browser, fixture_result):
    ctx, page, seen = _open(browser, fixture_result)
    try:
        _first_with_selector(page, seen)
        page.fill("#selector-input", "s2")
        _audit(page, seen, "two.test")
        assert seen[-1].get("selector") == "s2"
        assert page.input_value("#selector-input") == "s2"
        assert "sel=s2" in page.url
    finally:
        ctx.close()


def test_a_shared_link_keeps_its_selector_for_its_own_domain_only(browser, fixture_result):
    ctx, page, seen = _open(browser, fixture_result, path="/?d=one.test&sel=selector1")
    try:
        page.wait_for_selector("#results-list .result-card", state="attached")
        assert seen[-1].get("selector") == "selector1"
        _audit(page, seen, "two.test")
        assert "selector" not in seen[-1], seen[-1]
    finally:
        ctx.close()


def test_a_selector_error_leaves_the_field_where_it_can_be_corrected(browser, fixture_result):
    ctx, page, seen = _open(browser, fixture_result, errors_for=("bad.test",))
    try:
        page.click("#selector-toggle")
        page.fill("#selector-input", "bad_selector")
        page.fill("#domain-input", "bad.test")
        page.press("#domain-input", "Enter")
        page.wait_for_selector(".error-title")
        assert "Invalid DKIM selector" in page.text_content(".error-message")
        assert page.is_visible("#selector-input")
        assert page.input_value("#selector-input") == "bad_selector"
    finally:
        ctx.close()
