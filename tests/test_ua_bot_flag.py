"""The audit log's bot flag: device names are not bots, known tools are.

CLAUDE.md makes `bot` the one field that tells a crawler from a person, and
the usage counts read it. Matching "bot" as a plain substring marked a CUBOT
phone (a real phone brand) as a bot, while PageSpeed Insights (Lighthouse),
Search Console's URL inspection and Pingdom carry no marker the list knew
and counted as people.
"""
import pytest

from ua_classify import is_bot, ua_summary

PEOPLE = [
    "Mozilla/5.0 (Linux; Android 13; CUBOT KingKong 9) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0 Mobile Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_2) AppleWebKit/605.1.15 (KHTML, like Gecko) "
    "Version/17.2 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0",
]

TOOLS = [
    # PageSpeed Insights
    "Mozilla/5.0 (Linux; Android 11; moto g power (2022)) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36 Chrome-Lighthouse",
    # Search Console URL inspection
    "Mozilla/5.0 (Linux; Android 6.0.1; Nexus 5X Build/MMB29P) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36 "
    "(compatible; Google-InspectionTool/1.0;)",
    # Pingdom
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/120.0.0.0 Safari/537.36 PingdomTMS/2023.1",
    "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
    "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; bingbot/2.0; "
    "+http://www.bing.com/bingbot.htm) Chrome/116.0.1938.76 Safari/537.36",
    "Mozilla/5.0 (compatible; DuckDuckBot-Https/1.1; https://duckduckgo.com/duckduckbot)",
    "Mozilla/5.0 (compatible; AhrefsBot/7.0; +http://ahrefs.com/robot/)",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) "
    "Version/13.1.1 Safari/605.1.15 (Applebot/0.1; +http://www.apple.com/go/applebot)",
    "curl/8.5.0",
    "",
]


@pytest.mark.parametrize("ua", PEOPLE)
def test_a_browser_driven_by_a_person_is_not_a_bot(ua):
    assert not is_bot(ua), ua


@pytest.mark.parametrize("ua", TOOLS)
def test_crawlers_and_tools_are_bots(ua):
    assert is_bot(ua), ua


def test_the_phone_keeps_its_browser_label():
    assert ua_summary(PEOPLE[0]) == "Chrome / Android"
