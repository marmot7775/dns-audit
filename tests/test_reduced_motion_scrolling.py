"""prefers-reduced-motion stops animated scrolling as well as animations.

html carried scroll-behavior: smooth with no condition and nine calls in
app.js passed behavior: 'smooth', so with the setting on, Back to top still
glided across a results page thousands of pixels tall.
"""
import os
import re

import test_ui_consistency_a11y as ui

browser = ui.browser
fixture_result = ui.fixture_result


def _open(browser, reduced):
    ctx = browser.new_context(viewport={"width": 1280, "height": 900},
                              reduced_motion="reduce" if reduced else "no-preference")
    page = ctx.new_page()
    page.route("**/*", ui._serve)
    page.goto("http://dns-audit.test/")
    return ctx, page


def test_stylesheet_turns_smooth_scrolling_off_under_reduced_motion(browser):
    for reduced, want in ((True, "auto"), (False, "smooth")):
        ctx, page = _open(browser, reduced)
        try:
            assert page.evaluate("getComputedStyle(document.documentElement).scrollBehavior") == want
        finally:
            ctx.close()


def test_back_to_top_jumps_under_reduced_motion(browser, fixture_result):
    ctx, page = _open(browser, True)
    try:
        ui._render(page, fixture_result)
        page.evaluate("window.scrollTo(0, 3000)")
        page.wait_for_selector(".back-to-top.visible")
        assert page.evaluate("window.scrollY") > 2000
        # Read in the same task as the click: a jump has already landed, a
        # glide has barely started.
        y = page.evaluate("() => { document.querySelector('.back-to-top').click(); return window.scrollY; }")
        assert y == 0
    finally:
        ctx.close()


def test_script_scrolls_ask_the_helper_for_their_behaviour(browser):
    with open(os.path.join(ui.STATIC, "app.js"), encoding="utf-8") as f:
        js = f.read()
    literal = re.findall(r"behavior:\s*'smooth'", js)
    assert literal == [], "every scroll goes through scrollBehavior()"
    assert js.count("behavior: scrollBehavior()") >= 8
    for reduced, want in ((True, "auto"), (False, "smooth")):
        ctx, page = _open(browser, reduced)
        try:
            assert page.evaluate("scrollBehavior()") == want
        finally:
            ctx.close()
