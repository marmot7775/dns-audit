"""The Sender Map story drops Sendermap's "Not checked" sentence whole.

The sentence names the lookups this audit leaves off in the words of
Sendermap's command line ("turned off", "read only with --ct"). The page
cut it with a pattern that stopped at the first full stop, and the sentence
contains "crt.sh", so the tail stayed glued to the story: "(Microsoft
365).sh certificate log (read only with --ct)."
"""
import copy

from test_sender_map_visual import _page, _render, browser, senders_data  # noqa: F401

LEDE = ("Google Workspace receives the domain's mail. One service shows an account and "
        "nothing set up to send (Microsoft 365).")
GAPS = (" Not checked: the website (turned off), one certificate log that could not be read, "
        "and the crt.sh certificate log (read only with --ct).")


def _story(browser, data, story):  # noqa: F811
    data = copy.deepcopy(data)
    data["sendermap"]["story"] = story
    ctx, page, errors = _page(browser, "dark", 1280)
    try:
        _render(page, data)
        return page.text_content(".smap-story")
    finally:
        ctx.close()


def test_a_gaps_sentence_with_a_dot_inside_it_is_removed_whole(browser, senders_data):  # noqa: F811
    shown = _story(browser, senders_data, LEDE + GAPS)
    assert shown == LEDE
    assert "--" not in shown and "certificate log" not in shown


def test_a_story_with_no_gaps_sentence_is_shown_as_written(browser, senders_data):  # noqa: F811
    assert _story(browser, senders_data, LEDE) == LEDE


def test_a_gaps_sentence_about_a_failed_lookup_only_is_kept(browser, senders_data):  # noqa: F811
    # Nothing here is a setting or a flag: it is a real gap in this run.
    failed = " Not checked: one certificate log that could not be read."
    assert _story(browser, senders_data, LEDE + failed) == LEDE + failed
