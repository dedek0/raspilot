"""Residual operational security hardening tests (#18)."""

from __future__ import annotations

from pathlib import Path
from unittest import mock

import pytest

from device_manager import DeviceManager, FridaSetupError
from logcat_analyzer import analyze_logcat

ROOT = Path(__file__).resolve().parent.parent


def test_vendor_signals_ignore_tool_and_operator_lines():
    pkg = "com.example.app"
    pid = 4242
    lines = [
        f"10-16 10:00:00.000 {pid} {pid} I RASPilotModule: EVT|ready|pkg={pkg} safetynet integrity",
        f"10-16 10:00:00.000 {pid} {pid} I Vector: loading playintegrity hook for {pkg}",
        f"10-16 10:00:00.000 {pid} {pid} I {pkg}: SecShell integrity check failed",
    ]
    analysis = analyze_logcat(lines, package=pkg, pid=pid)
    assert len(analysis["vendor_signals"]) == 1
    assert "SecShell" in analysis["vendor_signals"][0]


def test_frida_expected_checksum_requires_valid_env():
    dm = DeviceManager()
    with mock.patch.dict("os.environ", {"RASPILOT_FRIDA_SHA256": "abc"}):
        with pytest.raises(FridaSetupError, match="RASPILOT_FRIDA_SHA256"):
            dm._expected_frida_sha256("1.0.0", "frida-server-1.0.0-android-arm64")
    with mock.patch.dict("os.environ", {"RASPILOT_FRIDA_SHA256": "a" * 64}):
        assert dm._expected_frida_sha256(
            "1.0.0", "frida-server-1.0.0-android-arm64"
        ) == "a" * 64


def test_frida_checksum_mismatch_aborts_before_install(tmp_path, monkeypatch):
    dm = DeviceManager()
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("RASPILOT_FRIDA_SHA256", "0" * 64)
    dm._local_frida_version = lambda: "1.0.0"
    dm._detect_abi = lambda: "arm64-v8a"

    dest = tmp_path / "dest"
    dest.mkdir()

    class Response:
        def __init__(self):
            self._chunks = [b"malicious binary"]

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self, size=-1):
            return self._chunks.pop(0) if self._chunks else b""

        def __iter__(self):
            return iter([b"malicious binary"])

    with mock.patch("urllib.request.urlopen", return_value=Response()):
        with pytest.raises(FridaSetupError, match="não confere"):
            dm._ensure_frida_binary(str(dest))


def test_transport_vpn_uses_platform_constant_markers():
    js = (ROOT / "scripts" / "proxy_bypass.js").read_text(encoding="utf-8")
    java = (
        ROOT / "instrumentation" / "xposed" / "src" / "com" / "raspilot"
        / "module" / "ProxyShield.java"
    ).read_text(encoding="utf-8")
    assert "Capabilities.TRANSPORT_VPN" in js
    assert "TRANSPORT_VPN" in java
    assert "resolveTransportVpn" in java


def test_device_smoke_removes_reverse_and_avoids_empty_serial():
    source = (ROOT / "tests" / "device_smoke.py").read_text(encoding="utf-8")
    assert 'dm.device_id or ""' not in source
    assert '"--remove"' in source
    assert "finally:" in source
