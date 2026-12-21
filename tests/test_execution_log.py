"""Minimal dedicated tests for execution_log.py."""

from __future__ import annotations

from execution_log import (
    MAX_EVIDENCE,
    STATUS_OUTCOMES,
    _evidence,
    _text,
    build_execution_log,
)


def test_text_normalizes_whitespace_and_truncates():
    assert _text("  a\n b  ") == "a b"
    assert _text("x" * 20, limit=5) == "xxxx…"
    assert _text(None) == ""


def test_evidence_limits_and_normalizes():
    assert _evidence(None) == []
    assert _evidence("one") == ["one"]
    items = _evidence([str(i) for i in range(MAX_EVIDENCE + 3)])
    assert len(items) == MAX_EVIDENCE + 1
    assert items[-1].startswith("(+3")


def test_status_outcomes_contract():
    assert STATUS_OUTCOMES == {
        "OK": "ok",
        "FALHOU": "failed",
        "SKIP": "skipped",
        "N/A": "not_applicable",
        "ERROR": "error",
    }


def test_build_execution_log_has_verdict_for_known_checks():
    for check in (
        "anti_root", "anti_frida", "anti_hooking", "anti_emulator",
        "anti_proxy", "ssl_pinning", "anti_tampering",
    ):
        result = {"protection_detected": False, "bypass_successful": None}
        trace = build_execution_log(check, result, "N/A")
        assert trace, check
        assert trace[-1]["phase"] == "verdict"
        assert trace[-1]["reported_status"] == "N/A"
