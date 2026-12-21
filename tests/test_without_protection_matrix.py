"""WITHOUT-protection matrix pinned at check and reporter levels (#13).

The app has no RASP: every check must report N/A with a reason (never
OK/FALHOU from a query or unattributed death). The service-level case is
covered by the pipeline and static-profile tests.
"""

from __future__ import annotations

from unittest import mock

import pytest

from checks.anti_emulator import AntiEmulatorCheck
from checks.anti_frida import AntiFridaCheck
from checks.anti_hooking import AntiHookingCheck
from checks.anti_proxy import AntiProxyCheck
from checks.anti_root import AntiRootCheck
from checks.anti_tampering import AntiTamperingCheck
from checks.ssl_pinning import SSLPinningCheck
from reporter import Reporter
from tests.conftest import FakeShellDM

CHECKS = (
    "anti_root", "anti_frida", "anti_hooking", "anti_emulator",
    "anti_proxy", "ssl_pinning", "anti_tampering",
)


def _profile(vector: str) -> dict:
    return {
        "available": True,
        "engine": "asc",
        "version": "0.1.2.post3",
        "package": "com.example.app",
        "vectors": {
            vector: {
                "present": False,
                "confidence": "none",
                "findings": [],
                "total": 0,
                "sources": [],
                "owners": {},
                "app_evidence": False,
                "effective": False,
            }
        },
        "coverage": {vector: {"possible_gaps": []}},
    }


@pytest.mark.parametrize(
    "check,vector",
    [
        ("anti_frida", "frida"),
        ("anti_root", "root"),
        ("anti_hooking", "hooking"),
        ("anti_emulator", "emulator"),
        ("anti_proxy", "proxy"),
        ("ssl_pinning", "pinning"),
        ("anti_tampering", "tamper"),
    ],
)
def test_reporter_without_protection_is_na_with_reason(check, vector):
    results = {
        "anti_root": {
            "is_rooted": False, "protection_detected": False,
            "status_hint": "N/A", "verdict_reason": "sem proteção",
            "bypass_successful": None,
        },
        "anti_frida": {
            "vulnerable": None, "protection_detected": False,
            "status_hint": "N/A", "verdict_reason": "sem proteção",
            "bypass_successful": None, "app_detection": {},
        },
        "ssl_pinning": {
            "pinning_detected": False, "pinning_type": "none",
            "bypass_successful": None,
            "bypass_skipped_reason": "sem pinning",
        },
        "anti_tampering": {
            "tamper_detected": None, "static_detected": False,
            "protection_detected": False, "status_hint": "N/A",
            "verdict_reason": "sem proteção", "bypass_successful": None,
        },
    }
    rep = Reporter(device_info={}, package_name="com.example.app")
    rep.collect(check, results.get(check, {
        "protection_detected": False,
        "bypass_successful": None,
        "bypass_skipped_reason": "sem proteção identificada",
    }))
    summary = rep.generate_json()["summary"][check]
    assert summary["status"] == "N/A", check
    assert summary["skip_reason"], check


def test_anti_frida_without_protection_skips_bypass_with_reason():
    dm = mock.MagicMock()
    check = AntiFridaCheck(dm, mode="bypass")
    detection = {
        "vulnerable": True,
        "detected": False,
        "observation_status": "observed",
        "detection_methods_found": [],
        "app_alive_at_end": True,
    }
    with mock.patch.object(
        check, "check_frida_processes", return_value={"detected": True}
    ), mock.patch.object(
        check, "check_frida_ports", return_value={"detected": False}
    ), mock.patch.object(
        check, "check_frida_threads", return_value={"detected": False}
    ), mock.patch.object(
        check, "check_frida_libraries", return_value={"detected": False}
    ), mock.patch.object(check, "attempt_bypass") as bypass:
        result = check.run_all(
            None, pid=1, app_detection=detection,
            static_profile=_profile("frida"),
        )
    bypass.assert_not_called()
    assert result["protection_detected"] is False
    assert result["status_hint"] == "N/A"
    assert "sem proteção" in result["bypass_skipped_reason"]


def test_anti_root_without_protection_is_na():
    result = AntiRootCheck(FakeShellDM({})).run_all(
        package_name="com.example.app",
        static_profile=_profile("root"),
    )
    assert result["protection_detected"] is False
    assert result["status_hint"] == "N/A"
    assert result["bypass_successful"] is None
    assert result["bypass_skipped_reason"]


def test_anti_hooking_and_emulator_without_protection_have_reasons():
    dm = mock.MagicMock()
    dm.run_shell.return_value = {"ok": True, "rc": 0, "stdout": "", "stderr": ""}
    dm.run_shell_root.return_value = dm.run_shell.return_value
    dm.is_app_alive.return_value = True
    dm.logcat_since.return_value = []
    dm.baseline = None
    dm.last_spawn_pid = 1
    dm.last_spawn_package = "com.example.app"
    dm.frida_port = 27999
    detection = {
        "detected": False,
        "detection_methods_found": [],
        "strong_signals": [],
        "weak_signals": [],
        "app_alive_at_end": True,
    }
    hook = AntiHookingCheck(dm, mode="bypass")
    with mock.patch.object(hook, "attempt_bypass") as bypass:
        res = hook.run_all(
            "com.example.app",
            precomputed_detection=detection,
            static_profile=_profile("hooking"),
        )
    bypass.assert_not_called()
    assert res["bypass_skipped_reason"]

    emu = AntiEmulatorCheck(dm, mode="bypass")
    with mock.patch.object(emu, "attempt_bypass") as bypass:
        res = emu.run_all(
            "com.example.app",
            precomputed_detection=detection,
            static_profile=_profile("emulator"),
        )
    bypass.assert_not_called()
    assert res["bypass_skipped_reason"]


def test_ssl_and_tamper_without_protection_are_na():
    ssl = SSLPinningCheck(mock.MagicMock(), mode="bypass")
    res = ssl.run_all(
        "com.example.app", static_profile=_profile("pinning")
    )
    assert res["bypass_successful"] is None
    status, _ = Reporter._status_for("ssl_pinning", res)
    assert status == "N/A"

    tamper = AntiTamperingCheck(mock.MagicMock(), mode="detect")
    res = tamper.run_all(
        package_name="com.example.app",
        static_profile=_profile("tamper"),
    )
    assert res["protection_detected"] is False
    assert res["bypass_successful"] is None


def test_anti_proxy_without_protection_is_na():
    dm = mock.MagicMock()
    dm.run_shell.return_value = {"ok": True, "rc": 0, "stdout": "", "stderr": ""}
    dm.run_shell_root.return_value = dm.run_shell.return_value
    dm.is_app_alive.return_value = True
    dm.logcat_since.return_value = []
    dm.baseline = None
    dm.last_spawn_pid = 1
    dm.last_spawn_package = "com.example.app"
    dm.frida_port = 27999
    check = AntiProxyCheck(dm, mode="bypass")
    detection = {
        "detected": False,
        "detection_methods_found": [],
        "observed": True,
        "app_alive_at_end": True,
    }
    with mock.patch.object(check, "attempt_bypass") as bypass:
        res = check.run_all(
            "com.example.app",
            precomputed_detection=detection,
            static_profile=_profile("proxy"),
        )
    bypass.assert_not_called()
    assert res["bypass_successful"] is None
    assert res["bypass_skipped_reason"]
    status, _ = Reporter._status_for("anti_proxy", res)
    assert status == "N/A"
