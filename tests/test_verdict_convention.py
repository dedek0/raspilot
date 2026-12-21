"""Unified verdict convention tests (issue #5).

These pin the cross-vector rules: self-report is not bypass success,
unattributed death is inconclusive, secondary emulator channels never
defeat a bypass, masked access is not double-counted as exposed, and no
protection means N/A with a reason.
"""

from __future__ import annotations

from unittest import mock

from checks.anti_emulator import AntiEmulatorCheck
from checks.anti_root import AntiRootCheck
from logcat_analyzer import classify_failure
from reporter import Reporter


def _static_profile(vector: str, present: bool) -> dict:
    return {
        "available": True,
        "engine": "asc",
        "version": "0.1.2.post3",
        "package": "com.example.app",
        "vectors": {
            vector: {
                "present": present,
                "confidence": "high" if present else "none",
                "findings": [] if not present else [{"evidence": "x"}],
                "total": 1 if present else 0,
                "sources": ["asc"],
                "owners": {},
                "app_evidence": present,
                "effective": present,
            }
        },
        "coverage": {},
    }


def _emulator_bypass(payloads):
    dm = mock.MagicMock()
    dm.last_spawn_package = "com.example.app"
    dm.last_spawn_pid = 123
    dm.frida_port = 27999
    dm.is_app_alive.return_value = True
    dm.logcat_since.return_value = []
    dm.baseline = None
    dm.logcat_mark.return_value = 0
    check = AntiEmulatorCheck(dm, no_java=True)

    class _Script:
        def unload(self):
            pass

    def fake_load_script(session, path, on_message=None, **kwargs):
        for payload in payloads:
            if on_message:
                on_message({"type": "send", "payload": payload}, None)
        return _Script()

    patches = [
        mock.patch(
            "checks.anti_emulator.load_script_file",
            side_effect=fake_load_script,
        ),
        mock.patch("checks.anti_emulator.load_stealth", return_value=[]),
        mock.patch("checks.anti_emulator.OBSERVATION_POLL_INTERVAL", 0.0),
    ]
    for patch in patches:
        patch.start()
    try:
        return check.attempt_bypass("com.example.app", window=1)
    finally:
        for patch in reversed(patches):
            patch.stop()


def test_secondary_channel_query_does_not_defeat_bypass():
    result = _emulator_bypass([
        {
            "type": "emulator-detection",
            "channel": "secondary",
            "method": "Settings.Secure.getString",
            "detail": "android_id=9774d56d682e549c",
            "kind": "query",
            "masked": False,
        },
        {
            "type": "emulator-detection",
            "channel": "decisive",
            "method": "SystemProperties.get",
            "detail": "ro.kernel.qemu",
            "kind": "query",
            "masked": True,
        },
    ])
    assert result["secondary_channels"]
    assert result["exposed_channels"] == []
    assert result["success"] is True


def test_masked_and_exposed_same_path_not_double_counted():
    result = _emulator_bypass([
        {
            "type": "emulator-detection",
            "channel": "decisive",
            "method": "Os.stat",
            "detail": "/dev/socket/qemud",
            "kind": "query",
            "masked": False,
        },
        {
            "type": "emulator-detection",
            "channel": "decisive",
            "method": "native.stat",
            "detail": "/dev/socket/qemud -> oculto",
            "kind": "query",
            "masked": True,
        },
    ])
    assert result["exposed_channels"] == []
    assert result["masked_channels"]
    assert result["success"] is True


def test_decisive_exposed_channel_still_defeats_bypass():
    result = _emulator_bypass([
        {
            "type": "emulator-detection",
            "channel": "decisive",
            "method": "SystemProperties.get",
            "detail": "ro.kernel.qemu",
            "kind": "query",
            "masked": True,
        },
        {
            "type": "emulator-detection",
            "channel": "decisive",
            "method": "File.exists",
            "detail": "/dev/qemu_pipe -> presente",
            "kind": "query",
            "masked": False,
        },
    ])
    assert result["exposed_channels"]
    assert result["success"] is False


def test_kill_without_healthy_baseline_is_not_rasp_reaction():
    analysis = {
        "death": {"detected": True, "kind": "kill", "signal": "SIGKILL"},
        "high_categories": {},
        "categories": {},
        "security_signals": [],
        "vendor_signals": [],
    }
    failure = classify_failure(analysis, None)
    assert failure["is_rasp"] is False
    assert failure["kind"] == "unknown_death"


def test_ssl_allowed_categories_ignore_root_reaction():
    analysis = {
        "death": {"detected": True, "kind": "kill", "signal": "SIGKILL"},
        "high_categories": {"root": 2},
        "categories": {"root": 2},
        "security_signals": [],
        "vendor_signals": [],
    }
    failure = classify_failure(
        analysis,
        {"available": True, "alive_at_end": True},
        allowed_categories=("tls",),
    )
    assert failure["is_rasp"] is False


def test_anti_root_without_protection_is_na_with_reason():
    from tests.conftest import FakeShellDM
    dm = FakeShellDM({})
    result = AntiRootCheck(dm).run_all(
        static_profile=_static_profile("root", False)
    )
    assert result["protection_detected"] is False
    assert result["status_hint"] == "N/A"
    assert result["bypass_skipped_reason"]
    status, summary = Reporter._status_for("anti_root", result)
    assert status == "N/A"


def test_reporter_no_protection_vectors_are_na_with_reason():
    for name in ("anti_hooking", "anti_emulator", "anti_proxy"):
        rep = Reporter(device_info={}, package_name="pkg")
        rep.collect(name, {
            "protection_detected": False,
            "bypass_successful": None,
        })
        summary = rep.generate_json()["summary"][name]
        assert summary["status"] == "N/A", name
        assert summary["skip_reason"], name


def test_fake_shell_dm_flags_unknown_and_prefers_specific_match():
    from tests.conftest import FakeShellDM

    dm = FakeShellDM({
        "pm list packages 2>/dev/null": "generic",
        "pm list packages 2>/dev/null | grep -i magisk": "magisk",
    })
    res = dm.run_shell("pm list packages 2>/dev/null | grep -i magisk")
    assert res["stdout"] == "magisk"
    dm.run_shell("comando-nao-mapeado")
    assert dm.unknown_commands == ["comando-nao-mapeado"]
    assert dm.unmatched_commands is dm.unknown_commands
