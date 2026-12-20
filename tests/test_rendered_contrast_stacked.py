"""Rendered text contrast where the token table cannot see it.

test_palette_contrast.py checks token pairs on the card surface. Three
rendered states slipped past it: the "Where does this record stand?" scale
dimmed its four inactive labels with opacity 0.5 (2.0:1 to 2.8:1), the amber
tag sat on the amber tint of the "Needs Attention" verdict panel (4.42:1 in
light), and the Run Audit button showed "Auditing..." at 65 percent opacity
(3.4:1). Measured here from computed styles, in both themes.
"""
import pytest

import test_ui_consistency_a11y as ui

_page, _render, CONTRAST_JS = ui._page, ui._render, ui.CONTRAST_JS
browser = ui.browser
fixture_result = ui.fixture_result

# Opacity of the element and every ancestor, multiplied: dimming is not in
# the computed colour, so a ratio from colours alone would miss it.
OPACITY_JS = """sel => {
    let o = 1;
    for (let e = document.querySelector(sel); e; e = e.parentElement) o *= parseFloat(getComputedStyle(e).opacity);
    return o;
}"""


@pytest.mark.parametrize("theme", ["dark", "light"])
def test_every_step_of_the_readiness_scale_is_readable(browser, fixture_result, theme):
    ctx, page, errors = _page(browser, theme, 390)
    try:
        _render(page, fixture_result)
        items = page.evaluate("[...document.querySelectorAll('.wd-scale-item')].map(e => e.className)")
        assert len(items) == 5, items
        for i in range(1, 6):
            sel = f".wd-scale .wd-scale-item:nth-child({i})"
            # Hidden panels still compute colours; opacity must not dim them.
            page.eval_on_selector(sel, "e => { for (let p = e; p; p = p.parentElement) if (p.tagName === 'DETAILS') p.open = true; }")
            assert page.evaluate(OPACITY_JS, sel) == 1, (sel, items[i - 1])
            ratio = page.evaluate(CONTRAST_JS, [sel, None])
            assert ratio >= 4.5, (theme, items[i - 1], round(ratio, 2))
        # Each colour as the current step: the record could be on any of them.
        for i in range(1, 6):
            sel = f".wd-scale .wd-scale-item:nth-child({i})"
            page.eval_on_selector(sel, "e => e.classList.add('wd-scale-active')")
            ratio = page.evaluate(CONTRAST_JS, [sel, None])
            page.eval_on_selector(sel, "e => { if (!e.hasAttribute('aria-current')) e.classList.remove('wd-scale-active'); }")
            assert ratio >= 4.5, (theme, "active", items[i - 1], round(ratio, 2))
        # The step the record is on is marked for assistive technology too,
        # not by colour alone.
        current = page.evaluate(
            "[...document.querySelectorAll('.wd-scale-item[aria-current]')].map(e => e.className)")
        assert len(current) == 1 and "wd-scale-active" in current[0], current
        assert errors == []
    finally:
        ctx.close()


@pytest.mark.parametrize("theme", ["dark", "light"])
def test_warn_tag_on_the_needs_attention_panel_is_readable(browser, fixture_result, theme):
    ctx, page, errors = _page(browser, theme, 390)
    try:
        _render(page, fixture_result)
        # The fixture's verdict is "monitoring"; "attention" uses the same
        # markup with this class (verdictClasses in app.js).
        page.eval_on_selector(".rb-verdict", "e => { e.classList.remove('rb-verdict-monitoring'); e.classList.add('rb-verdict-attention'); }")
        ratio = page.evaluate(CONTRAST_JS, [".rb-verdict-attention .tag", None])
        assert ratio >= 4.5, (theme, round(ratio, 2))
    finally:
        ctx.close()


@pytest.mark.parametrize("theme", ["dark", "light"])
def test_auditing_label_is_not_dimmed_while_the_audit_runs(browser, theme):
    ctx, page, errors = _page(browser, theme, 390)
    try:
        page.evaluate("showLoading()")
        assert page.get_attribute("#audit-btn", "aria-disabled") == "true"
        assert "Auditing" in page.text_content("#audit-btn")
        assert page.evaluate(OPACITY_JS, "#audit-btn") == 1
        assert page.evaluate(CONTRAST_JS, ["#audit-btn", None]) >= 4.5
        # A button that is disabled and not loading stays dimmed as before.
        page.evaluate("document.getElementById('audit-btn').classList.remove('is-loading')")
        assert page.evaluate(OPACITY_JS, "#audit-btn") < 1
    finally:
        ctx.close()
