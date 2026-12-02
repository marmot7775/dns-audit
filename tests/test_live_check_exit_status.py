"""tools/live_check.py is a smoke test: it must fail when the audits did.

/api/audit answers HTTP 200 with an error code and no checks when the engine
crashes, times out or refuses the domain. The tool read that as an audit,
printed a table of dashes and exited 0.
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools"))

import live_check  # noqa: E402


class _Resp:
    def __init__(self, body, status=200):
        self._body, self.status_code = body, status

    def raise_for_status(self):
        if self.status_code >= 400:
            raise live_check.requests.HTTPError(f"HTTP {self.status_code}")

    def json(self):
        return self._body


def _run(monkeypatch, capsys, body, status=200):
    monkeypatch.setattr(live_check.requests, "get", lambda *a, **k: _Resp(body, status))
    monkeypatch.setattr(sys, "argv", ["live_check.py", "--domains", "example.com"])
    code = live_check.main()
    return code, capsys.readouterr().out


@pytest.mark.parametrize("error", ["server_error", "timeout", "domain_not_found"])
def test_an_audit_that_came_back_as_an_error_fails_the_run(monkeypatch, capsys, error):
    code, out = _run(monkeypatch, capsys, {"domain": "example.com", "checks": [], "error": error})
    assert code == 1
    assert error in out, "the error code is printed"
    assert "DMARC" not in out, "no table of dashes for an audit that did not happen"


def test_a_body_with_no_checks_fails_the_run(monkeypatch, capsys):
    code, out = _run(monkeypatch, capsys, {"domain": "example.com", "checks": []})
    assert code == 1 and "no checks returned" in out


def test_an_http_error_still_fails_the_run(monkeypatch, capsys):
    assert _run(monkeypatch, capsys, {}, status=503)[0] == 1


def test_a_real_audit_passes_and_prints_its_cards(monkeypatch, capsys):
    code, out = _run(monkeypatch, capsys, {"checks": [
        {"name": "DMARC", "status": "pass", "pill_label": "Pass"}]})
    assert code == 0
    assert "DMARC" in out and "pass" in out
