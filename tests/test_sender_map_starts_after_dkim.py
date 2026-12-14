"""The sender map starts when the DKIM check has its answer, beside the
rest of Phase 2, and not after the slowest of them.

On a full audit the certificate log read takes most of the wall clock. The
map used to start only when every Phase 2 check had finished, so its own
seconds were added on top of the slowest check. It still waits for DKIM: the
map reads the selector answers the sweep cached, and a zone that dropped the
sweep's probes gets no map (tests/test_dkim_dropped_queries.py).
"""
import os
import sys
import threading

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import audit_engine

ZONE = {
    "example.test": {"TXT": ["v=spf1 -all"], "MX": [(0, "mx.example.test")]},
    "mx.example.test": {"A": ["192.0.2.1"]},
    "_dmarc.example.test": {"TXT": ["v=DMARC1; p=reject; rua=mailto:d@example.test"]},
}


def test_the_map_starts_while_a_slower_check_is_still_running(audit, monkeypatch):
    map_started = threading.Event()
    order = []
    real_mta_sts = audit_engine.check_mta_sts

    def slow_mta_sts(domain):
        # Held until the map has started. Before the change this waited the
        # whole five seconds, because the map came after every check.
        order.append("map first" if map_started.wait(5) else "check first")
        return real_mta_sts(domain)

    def fake_map(domain, budget):
        map_started.set()
        return None

    monkeypatch.setattr(audit_engine, "check_mta_sts", slow_mta_sts)
    monkeypatch.setattr(audit_engine, "map_senders", fake_map)
    result = audit(ZONE, "example.test", scope="email_security")
    assert order == ["map first"]
    assert result["vendors_status"] == "unavailable"


def test_the_map_does_not_start_before_dkim_has_answered(audit, monkeypatch):
    seen = {}
    real_dkim = audit_engine.smart_dkim_check
    dkim_done = threading.Event()

    def dkim(*args, **kwargs):
        raw = real_dkim(*args, **kwargs)
        dkim_done.set()
        return raw

    def fake_map(domain, budget):
        seen["dkim_done"] = dkim_done.is_set()
        return None

    monkeypatch.setattr(audit_engine, "smart_dkim_check", dkim)
    monkeypatch.setattr(audit_engine, "map_senders", fake_map)
    audit(ZONE, "example.test", scope="email_security")
    assert seen == {"dkim_done": True}


def test_a_scope_with_no_dkim_check_still_gets_its_map(audit, monkeypatch):
    seen = []
    monkeypatch.setattr(audit_engine, "map_senders",
                        lambda domain, budget: seen.append(domain))
    audit(ZONE, "example.test", scope="dmarc")
    assert seen == ["example.test"]
