"""The page asks for a new run when the visitor reruns the audit on screen,
and says so when what it shows is a saved result.

The change set says "After you publish, run this audit again". The page sent
the same request as the first time, so the server answered from its five
minute memory, and nothing on the page said the answer was a replay.
"""
import json

from test_ct_retry import GOOD_CARD, _data
from test_ui_consistency_a11y import _page, _render, browser  # noqa: F401


def _capture_streams(page, result):
    urls = []

    def _answer(route):
        urls.append(route.request.url)
        body = "data: " + json.dumps({"done": True, "result": result, "cached": False}) + "\n\n"
        route.fulfill(status=200, content_type="text/event-stream", body=body)

    page.route("**/api/audit/stream*", _answer)
    return urls


def test_running_the_audit_on_screen_again_asks_for_a_new_run(browser, audit):  # noqa: F811
    data = _data(audit)
    ctx, page, errors = _page(browser, "dark", 1280)
    try:
        page.route("**/api/ct*", lambda r: r.fulfill(status=200, content_type="application/json",
                                                      body=json.dumps(GOOD_CARD)))
        urls = _capture_streams(page, data)
        # Nothing on screen yet: a first audit is an ordinary request.
        page.evaluate("d => { setActiveScope(d.scope); return runAudit(d.domain); }", data)
        page.wait_for_selector("#results-list .result-card", state="attached")
        assert "fresh=1" not in urls[-1]
        # The same domain and scope again is a rerun.
        page.evaluate("d => runAudit(d.domain)", data)
        page.wait_for_selector("#results-list .result-card", state="attached")
        assert len(urls) == 2 and "fresh=1" in urls[-1]
        # Another domain is not.
        page.evaluate("() => runAudit('other.test')")
        page.wait_for_timeout(200)
        assert "fresh=1" not in urls[-1]
        assert not errors, errors
    finally:
        ctx.close()


def test_the_change_set_rerun_button_asks_for_a_new_run(browser, audit):  # noqa: F811
    data = _data(audit)
    assert data["security_roadmap"]["change_set"]["entries"], "fixture has no change set"
    ctx, page, errors = _page(browser, "dark", 1280)
    try:
        page.route("**/api/ct*", lambda r: r.fulfill(status=200, content_type="application/json",
                                                      body=json.dumps(GOOD_CARD)))
        urls = _capture_streams(page, data)
        page.evaluate("d => setActiveScope(d.scope)", data)
        _render(page, data)
        page.evaluate("() => document.querySelector('[data-rtc-rerun]').click()")
        page.wait_for_timeout(300)
        assert urls and "fresh=1" in urls[-1]
        assert not errors, errors
    finally:
        ctx.close()


def test_a_saved_result_says_so_and_offers_a_new_run(browser, audit):  # noqa: F811
    data = _data(audit)
    ctx, page, errors = _page(browser, "dark", 1280)
    try:
        page.route("**/api/ct*", lambda r: r.fulfill(status=200, content_type="application/json",
                                                      body=json.dumps(GOOD_CARD)))
        urls = _capture_streams(page, data)
        page.evaluate("d => setActiveScope(d.scope)", data)
        _render(page, data)
        assert page.locator(".audit-cached-note").count() == 0, "a new run is not marked saved"

        # As the stream marks it, and as the JSON endpoint marks it.
        for flag in ("_cached", "cached"):
            _render(page, {**data, flag: True})
            note = page.text_content(".audit-cached-note")
            assert "Saved result from" in note and "ago" in note, note
        page.click(".audit-cached-note button")
        page.wait_for_timeout(300)
        assert urls and "fresh=1" in urls[-1]
        assert not errors, errors
    finally:
        ctx.close()


def test_a_retried_ct_card_that_needs_attention_says_the_plan_is_older(browser, audit):  # noqa: F811
    data = _data(audit)
    warn = {**GOOD_CARD, "status": "warn", "pill_label": "Could be stronger"}
    ctx, page, errors = _page(browser, "dark", 1280)
    try:
        page.route("**/api/ct*", lambda r: r.fulfill(status=200, content_type="application/json",
                                                      body=json.dumps(warn)))
        _render(page, data)
        page.evaluate("() => retryCt(lastAuditData, true)")
        page.wait_for_function("() => document.getElementById('check-certificate-transparency').dataset.status === 'warn'")
        assert "Run the audit again" in page.text_content("#check-certificate-transparency .ct-retry")
        assert not errors, errors
    finally:
        ctx.close()
