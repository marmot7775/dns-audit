"""The Records to change stepper keeps keyboard focus and clears its prompts.

Pressing Enter on "Check that it is live", "Next step" or "Back" sent focus
to <body>: the check button was disabled while it held focus, and a step
change hid the row that held the focused button (WCAG 2.4.3). The blocker
prompt on an enforcing step ("Tick the box once ...") also stayed on screen
after the box was ticked. Rendered from the fixture zone, whose first step is
a held DMARC step that can be checked.
"""
import json

import test_ui_consistency_a11y as ui

_page, _render = ui._page, ui._render
browser = ui.browser
fixture_result = ui.fixture_result

ACTIVE = """() => {
    const a = document.activeElement;
    const row = a && a.closest ? a.closest('.rtc-row') : null;
    return {tag: a ? a.tagName : '', cls: a ? a.className : '',
            step: row ? row.dataset.rtcStep : null};
}"""
ROW = '.rtc-row[data-rtc-step="%d"] '


def _stepper(browser, data, answer):
    ctx, page, errors = _page(browser, "dark", 1280)
    page.route("**/api/step-check*", lambda route: route.fulfill(
        status=200, content_type="application/json", body=json.dumps(answer)))
    _render(page, data, open_checks=False)
    page.wait_for_selector(ROW % 1 + "[data-rtc-check]", state="visible")
    return ctx, page, errors


def test_check_button_keeps_focus_after_the_lookup(browser, fixture_result):
    ctx, page, errors = _stepper(browser, fixture_result,
                                 {"state": "not_yet", "note": "A different value is published."})
    try:
        page.check(ROW % 1 + "[data-rtc-confirm]")
        page.focus(ROW % 1 + "[data-rtc-check]")
        page.keyboard.press("Enter")
        page.wait_for_function(
            "document.querySelector('.rtc-row[data-rtc-step=\"1\"] [data-rtc-result]')"
            ".textContent.startsWith('Not yet.')")
        at = page.evaluate(ACTIVE)
        assert at["tag"] == "BUTTON" and "rtc-check" in at["cls"], at
        # The button answers a second press: it was not left switched off.
        page.keyboard.press("Enter")
        page.wait_for_timeout(200)
        assert page.evaluate(ACTIVE)["tag"] == "BUTTON"
        assert errors == []
    finally:
        ctx.close()


def test_next_and_back_move_focus_to_the_step_shown(browser, fixture_result):
    ctx, page, errors = _stepper(browser, fixture_result, {"state": "live", "note": "It is published."})
    try:
        page.check(ROW % 1 + "[data-rtc-confirm]")
        page.focus(ROW % 1 + "[data-rtc-check]")
        page.keyboard.press("Enter")
        page.wait_for_selector(ROW % 1 + "[data-rtc-next]:not([disabled])")
        page.focus(ROW % 1 + "[data-rtc-next]")
        page.keyboard.press("Enter")
        page.wait_for_selector(ROW % 2, state="visible")
        at = page.evaluate(ACTIVE)
        assert at["step"] == "2", at
        page.focus(ROW % 2 + "[data-rtc-back]")
        page.keyboard.press("Enter")
        page.wait_for_selector(ROW % 1, state="visible")
        at = page.evaluate(ACTIVE)
        assert at["step"] == "1", at
        assert errors == []
    finally:
        ctx.close()


def test_skip_moves_focus_to_the_next_step(browser, fixture_result):
    ctx, page, errors = _stepper(browser, fixture_result, {"state": "live", "note": "It is published."})
    try:
        page.check(ROW % 1 + "[data-rtc-confirm]")
        page.click(ROW % 1 + "[data-rtc-check]")
        page.wait_for_selector(ROW % 1 + "[data-rtc-next]:not([disabled])")
        page.click(ROW % 1 + "[data-rtc-next]")
        skip = page.query_selector(ROW % 2 + "[data-rtc-skip]")
        assert skip is not None, "the fixture's second step is optional"
        skip.focus()
        page.keyboard.press("Enter")
        page.wait_for_selector(ROW % 3, state="visible")
        assert page.evaluate(ACTIVE)["step"] == "3"
    finally:
        ctx.close()


def test_tick_the_box_prompt_goes_once_the_box_is_ticked(browser, fixture_result):
    ctx, page, errors = _stepper(browser, fixture_result, {"state": "live", "note": "It is published."})
    try:
        result = ROW % 1 + "[data-rtc-result]"
        assert page.text_content(result) == "Tick the box once your reports show every sender passing."
        assert page.is_disabled(ROW % 1 + "[data-rtc-check]")
        page.check(ROW % 1 + "[data-rtc-confirm]")
        assert page.text_content(result) == ""
        assert page.is_enabled(ROW % 1 + "[data-rtc-check]")
        # Unticked, the condition is unmet again and the prompt returns.
        page.uncheck(ROW % 1 + "[data-rtc-confirm]")
        assert page.text_content(result).startswith("Tick the box")
        assert errors == []
    finally:
        ctx.close()
