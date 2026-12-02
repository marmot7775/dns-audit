"""The Certificate Transparency retry does not shut an open card.

When the retry lands the page swaps the card for a fresh one. The swap
closed a card the reader had open and dropped keyboard focus to <body>, and
the headline and plan, written before the logs answered, said nothing about
a result that came back amber.
"""
import copy
import json

import test_ui_consistency_a11y as ui

_page, _render = ui._page, ui._render
browser = ui.browser
fixture_result = ui.fixture_result

CT = "#check-certificate-transparency"


def _retried(browser, data, status):
    card = copy.deepcopy(next(c for c in data["checks"] if c["name"] == "Certificate Transparency"))
    assert card["status"] == "unavailable"
    card.update(status=status, pill_label="Could be stronger" if status == "warn" else "Pass",
                verdict="2 certificates from an issuer CAA does not allow" if status == "warn"
                else "No unexpected certificates")
    ctx, page, errors = _page(browser, "dark", 1280)
    page.route("**/api/ct*", lambda route: route.fulfill(
        status=200, content_type="application/json", body=json.dumps(card)))
    _render(page, data)
    return ctx, page, errors


def test_open_card_stays_open_and_keeps_focus_when_the_retry_lands(browser, fixture_result):
    ctx, page, errors = _retried(browser, fixture_result, "warn")
    try:
        page.evaluate("setCardExpanded(document.querySelector('%s'), true)" % CT)
        page.focus(CT + " .result-header")
        page.evaluate("retryCt(lastAuditData, false)")
        page.wait_for_function("document.querySelector('%s').classList.contains('status-warn')"
                               " || document.querySelector('%s .tag-warn, %s .status-warn')" % (CT, CT, CT))
        m = page.evaluate("""() => {
            const c = document.querySelector('%s');
            return {open: c.classList.contains('expanded'),
                    aria: c.querySelector('.result-header').getAttribute('aria-expanded'),
                    focus: c.contains(document.activeElement)};
        }""" % CT)
        assert m == {"open": True, "aria": "true", "focus": True}, m
        assert errors == []
    finally:
        ctx.close()


def test_closed_card_stays_closed_and_focus_is_left_alone(browser, fixture_result):
    ctx, page, errors = _retried(browser, fixture_result, "pass")
    try:
        page.focus("#share-btn")
        page.evaluate("retryCt(lastAuditData, false)")
        page.wait_for_function("lastAuditData.checks.find(c => c.name === 'Certificate Transparency').status === 'pass'")
        page.wait_for_timeout(100)
        assert page.evaluate("document.querySelector('%s').classList.contains('expanded')" % CT) is False
        assert page.evaluate("document.activeElement.id") == "share-btn"
        # A pass adds nothing to act on, so the headline needs no note.
        assert page.query_selector(".ct-late-note") is None
    finally:
        ctx.close()


def test_headline_says_it_predates_a_retried_card_that_needs_work(browser, fixture_result):
    ctx, page, errors = _retried(browser, fixture_result, "warn")
    try:
        page.evaluate("retryCt(lastAuditData, false)")
        page.wait_for_selector("#executive-summary .ct-late-note")
        text = page.text_content("#executive-summary .ct-late-note")
        assert "2 certificates from an issuer CAA does not allow" in text
        assert "plan" in text and "--" not in text and "—" not in text
        page.click("#executive-summary .ct-late-note button")
        page.wait_for_function("document.querySelector('%s').classList.contains('expanded')" % CT)
    finally:
        ctx.close()
