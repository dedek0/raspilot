"""Instrumentation and liveness stability tests (#14)."""

from __future__ import annotations

from unittest import mock

from checks.anti_emulator import AntiEmulatorCheck
from checks.anti_frida import AntiFridaCheck
from checks.anti_hooking import AntiHookingCheck


class _Session:
    def __init__(self):
        self.detached = False

    def create_script(self, source, **kwargs):
        return mock.MagicMock()

    def detach(self):
        self.detached = True


def test_emulator_bypass_resumes_spawn_when_load_raises(monkeypatch):
    dm = mock.MagicMock()
    dm.spawn_app.return_value = _Session()
    dm.last_spawn_pid = 123
    dm.get_app_pid.return_value = 123
    dm.is_app_alive.return_value = True
    dm.logcat_mark.return_value = 0
    dm.logcat_since.return_value = []
    dm.baseline = None
    dm.frida_port = 27999
    dm.last_spawn_package = "com.example.app"
    check = AntiEmulatorCheck(dm, no_java=True)
    with mock.patch(
        "checks.anti_emulator.load_stealth",
        side_effect=RuntimeError("falha antes do resume"),
    ):
        check.attempt_bypass("com.example.app", window=1)
    dm.resume_app.assert_called()


def test_emulator_analyze_since_exception_is_contained(monkeypatch):
    dm = mock.MagicMock()
    dm.baseline = None
    dm.is_app_alive.return_value = True
    dm.logcat_mark.return_value = 0
    check = AntiEmulatorCheck(dm, no_java=True)
    monkeypatch.setattr(
        "checks.anti_emulator.analyze_since",
        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("logcat boom")),
    )
    # Bypass path with precomputed? Call attempt_bypass with fake scripts.
    class _Script:
        def unload(self):
            pass

    with mock.patch(
        "checks.anti_emulator.load_script_file", return_value=_Script()
    ), mock.patch(
        "checks.anti_emulator.load_stealth", return_value=[]
    ), mock.patch(
        "checks.anti_emulator.OBSERVATION_POLL_INTERVAL", 0.0
    ):
        # spawn succeeds; analyze_since raising must not escape
        dm.spawn_app.return_value = _Session()
        dm.last_spawn_pid = 123
        dm.get_app_pid.return_value = 123
        res = check.attempt_bypass("com.example.app", window=1)
    assert "error" in res or "skipped_reason" in res


def test_emulator_classify_device_exception_is_contained(monkeypatch):
    check = AntiEmulatorCheck(mock.MagicMock(), mode="detect")
    monkeypatch.setattr(
        check, "classify_device",
        lambda: (_ for _ in ()).throw(RuntimeError("adb boom")),
    )
    res = check.run_all(
        "com.example.app",
        precomputed_detection={
            "detected": False, "observation_status": "not_applicable",
        },
    )
    assert res["device_environment"]["error"]


def test_frida_observation_missing_pid_is_not_alive():
    dm = mock.MagicMock()
    dm.logcat_mark.return_value = 0
    dm.logcat_since.return_value = []
    dm.baseline = None
    session = _Session()
    check = AntiFridaCheck(dm, no_java=True)
    with mock.patch("checks.anti_frida.OBSERVATION_POLL_INTERVAL", 0.0):
        res = check.check_frida_detection_in_app(
            session, window=1, pid=None, package_name="com.example.app"
        )
    assert res["app_alive_at_end"] is None


def test_hooking_spawn_failure_liveness_is_unknown():
    dm = mock.MagicMock()
    dm.run_shell.return_value = {"ok": True, "rc": 0, "stdout": "", "stderr": ""}
    dm.run_shell_root.return_value = dm.run_shell.return_value
    dm.spawn_app.side_effect = RuntimeError("spawn falhou")
    check = AntiHookingCheck(dm, mode="detect")
    res = check.run_all(
        "com.example.app",
        static_profile={"available": False},
    )
    assert res["app_detection"]["app_alive_at_end"] is None
