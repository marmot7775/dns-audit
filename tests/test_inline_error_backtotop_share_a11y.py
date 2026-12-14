"""Three accessibility faults on the home and results pages.

The inline domain error was not announced and the input was not marked
invalid. The Back to top button took keyboard focus while it was invisible
(opacity 0 until the page is scrolled). The Share button opens a menu and
did not say so, and Escape left focus on <body>.
"""
import test_ui_consistency_a11y as ui

_page, _render = ui._page, ui._render
browser = ui.browser
fixture_result = ui.fixture_result


def test_inline_domain_error_is_announced_and_tied_to_the_input(browser):
    ctx, page, errors = _page(browser, "dark", 1280)
    try:
        page.fill("#domain-input", "not a domain")
        page.press("#domain-input", "Enter")
        page.wait_for_selector("#domain-inline-error", state="visible")
        m = page.evaluate("""() => {
            const e = document.getElementById('domain-inline-error');
            const i = document.getElementById('domain-input');
            return {role: e.getAttribute('role'), text: e.textContent,
                    invalid: i.getAttribute('aria-invalid'), by: i.getAttribute('aria-describedby')};
        }""")
        assert m["role"] == "alert" and "does not look like a valid domain" in m["text"], m
        assert m["invalid"] == "true" and m["by"] == "domain-inline-error", m
        # Typing clears the error and both marks.
        page.fill("#domain-input", "example.com")
        page.dispatch_event("#domain-input", "input")
        m = page.evaluate("""() => {
            const i = document.getElementById('domain-input');
            return [i.getAttribute('aria-invalid'), i.getAttribute('aria-describedby'),
                    document.getElementById('domain-inline-error').offsetParent !== null];
        }""")
        assert m == [None, None, False], m
    finally:
        ctx.close()


def test_invisible_back_to_top_is_not_a_keyboard_stop(browser):
    ctx, page, errors = _page(browser, "dark", 1280)
    try:
        page.wait_for_selector(".back-to-top", state="attached")
        assert page.evaluate("getComputedStyle(document.querySelector('.back-to-top')).visibility") == "hidden"
        page.evaluate("() => { const l = [...document.querySelectorAll('footer a')].pop(); l.focus(); }")
        page.keyboard.press("Tab")
        assert page.evaluate("document.activeElement.className") != "back-to-top"
        # Scrolled, it shows and takes focus again.
        page.evaluate("document.body.style.minHeight = '4000px'; window.scrollTo(0, 1500)")
        page.wait_for_selector(".back-to-top.visible")
        page.wait_for_function("getComputedStyle(document.querySelector('.back-to-top')).visibility === 'visible'")
        page.focus(".back-to-top")
        assert "back-to-top" in page.evaluate("document.activeElement.className")
    finally:
        ctx.close()


def test_share_button_exposes_its_menu_and_escape_returns_focus(browser, fixture_result):
    ctx, page, errors = _page(browser, "dark", 1280)
    try:
        _render(page, fixture_result, open_checks=False)
        attrs = "() => { const b = document.getElementById('share-btn'); return [b.getAttribute('aria-haspopup'), b.getAttribute('aria-expanded'), b.title]; }"
        popup, expanded, title = page.evaluate(attrs)
        assert popup == "menu" and expanded == "false"
        assert "link" not in title.lower(), "the button opens a menu of four ways to share"
        page.focus("#share-btn")
        page.keyboard.press("Enter")
        page.wait_for_selector("#share-dropdown", state="visible")
        assert page.evaluate(attrs)[1] == "true"
        m = page.evaluate("""() => ({
            role: document.getElementById('share-dropdown').getAttribute('role'),
            items: [...document.querySelectorAll('#share-dropdown .share-option')].map(e => e.getAttribute('role')),
            inMenu: !!document.activeElement.closest('#share-dropdown'),
        })""")
        assert m == {"role": "menu", "items": ["menuitem"] * 4, "inMenu": True}, m
        page.keyboard.press("ArrowDown")
        assert page.evaluate("document.activeElement.dataset.action") == "copy-summary"
        page.keyboard.press("Escape")
        page.wait_for_selector("#share-dropdown", state="detached")
        assert page.evaluate("document.activeElement.id") == "share-btn"
        assert page.evaluate(attrs)[1] == "false"
        assert errors == []
    finally:
        ctx.close()


def test_escape_closes_the_share_menu_from_the_moment_it_shows(browser, fixture_result):
    """The Escape listener waited on a timer, so a key that arrived before the
    timer ran left the menu open: here, a key in the same task as the click."""
    ctx, page, errors = _page(browser, "dark", 1280)
    try:
        _render(page, fixture_result, open_checks=False)
        left_open = page.evaluate("""() => {
            document.getElementById('share-btn').click();
            const menu = document.getElementById('share-dropdown');
            menu.querySelector('.share-option').dispatchEvent(
                new KeyboardEvent('keydown', {key: 'Escape', bubbles: true}));
            return !!document.getElementById('share-dropdown');
        }""")
        assert not left_open
        assert page.evaluate("document.getElementById('share-btn').getAttribute('aria-expanded')") == "false"
        assert errors == []
    finally:
        ctx.close()
