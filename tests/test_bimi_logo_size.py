"""BIMI logo size: over 32 KB warns, and a read cut short is not parsed.

draft-svg-tiny-ps-abrotman says the logo file "SHOULD NOT exceed 32
kilobytes", and mailbox providers apply that limit, so a 100 KB logo is not a
clean pass. This audit stops reading at 1 MB; parsing the bytes it stopped
at reported a well-formed file as "could not be parsed as XML", a verdict
about bytes the audit never finished reading.
"""
ORG = "t.test"
SVG_HEAD = ('<svg xmlns="http://www.w3.org/2000/svg" version="1.2" baseProfile="tiny-ps" '
            'width="96" height="96" viewBox="0 0 96 96"><title>Example</title>')
SVG_TAIL = '<rect width="100" height="100"/></svg>'


def _logo(size):
    pad = "<!--" + "x" * max(0, size - len(SVG_HEAD) - len(SVG_TAIL) - 7) + "-->"
    return SVG_HEAD + pad + SVG_TAIL


def _zone():
    return {
        ORG: {"MX": [(10, f"mail.{ORG}")], "NS": [f"ns1.{ORG}", f"ns2.{ORG}"],
              "A": ["192.0.2.10"], "TXT": ["v=spf1 mx -all"]},
        f"mail.{ORG}": {"A": ["192.0.2.1"]},
        f"_dmarc.{ORG}": {"TXT": ["v=DMARC1; p=reject"]},
        f"default._bimi.{ORG}": {"TXT": [f"v=BIMI1; l=https://{ORG}/logo.svg;"]},
    }


def _card(audit, logo):
    result = audit(_zone(), ORG, scope="email_security", bimi_logo=logo)
    return next(c for c in result["checks"] if c["name"] == "BIMI")


def _texts(card):
    return " ".join(d["text"] for d in card["details"])


def test_a_small_logo_passes(audit):
    assert _card(audit, _logo(2000))["status"] == "pass"


def test_a_100_kb_logo_warns_about_the_32_kb_limit(audit):
    card = _card(audit, _logo(100_000))
    assert card["status"] == "warn", card["details"]
    assert "32 KB" in _texts(card)


def test_a_logo_over_1_mb_is_not_called_invalid_xml(audit):
    card = _card(audit, _logo(1_200_000))
    text = _texts(card)
    assert "1MB" in text or "1 MB" in text
    assert "not valid XML" not in text
    assert "could not be parsed" not in text
    assert "SVG validation failed" not in text
