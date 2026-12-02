"""
A failed audit log write is logged at ERROR and shows on /api/health.

The audit log went silent for 85 hours in November with nothing in
errors.log. A write that fails inside a logging handler never raises: emit
catches the error and hands it to handleError, which prints to stderr and
moves on, so the try/except around audit_logger.info never saw it, and its
warning would have missed errors.log (ERROR only) anyway. The audit handler
now records each successful write and logs each failure at ERROR, and
/api/health reports how long ago the log last took a line and how many
writes it has refused since start.
"""
import json
import logging
import os
import sys

from fastapi.testclient import TestClient

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import server as server_module  # noqa: E402


def _reset_state(monkeypatch):
    monkeypatch.setitem(server_module._audit_log_state, "last_write", None)
    monkeypatch.setitem(server_module._audit_log_state, "write_errors", 0)


def test_successful_write_sets_last_write(tmp_path, monkeypatch):
    _reset_state(monkeypatch)
    handler = server_module._AuditFileHandler(str(tmp_path / "audit.log"))
    record = logging.LogRecord("t", logging.INFO, __file__, 1, json.dumps({"a": 1}), None, None)
    handler.emit(record)
    handler.close()
    assert server_module._audit_log_state["last_write"] is not None
    assert server_module._audit_log_state["write_errors"] == 0
    assert (tmp_path / "audit.log").read_text().strip() == '{"a": 1}'


def test_failed_write_counts_and_logs_error(tmp_path, monkeypatch, caplog):
    _reset_state(monkeypatch)
    handler = server_module._AuditFileHandler(str(tmp_path / "audit.log"))

    def broken_format(record):
        raise OSError("No space left on device")

    monkeypatch.setattr(handler, "format", broken_format)
    record = logging.LogRecord("t", logging.INFO, __file__, 1, "x", None, None)
    with caplog.at_level(logging.ERROR, logger="dns-auditor"):
        handler.emit(record)  # must not raise
    handler.close()
    assert server_module._audit_log_state["write_errors"] == 1
    assert server_module._audit_log_state["last_write"] is None
    assert any("Audit log write failed" in r.getMessage() and r.levelno == logging.ERROR
               for r in caplog.records)


def test_health_reports_audit_log_fields(monkeypatch):
    _reset_state(monkeypatch)
    body = TestClient(server_module.app).get("/api/health").json()
    assert body["audit_log_age_s"] is None
    assert body["audit_log_write_errors"] == 0

    monkeypatch.setitem(server_module._audit_log_state, "last_write",
                        server_module.time.time() - 120)
    monkeypatch.setitem(server_module._audit_log_state, "write_errors", 3)
    body = TestClient(server_module.app).get("/api/health").json()
    assert 119 <= body["audit_log_age_s"] <= 125
    assert body["audit_log_write_errors"] == 3
