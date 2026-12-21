"""Fine-tuned evidence calibration tests (#15)."""

from __future__ import annotations

from unittest import mock

from checks.anti_emulator import AntiEmulatorCheck
from checks.anti_frida import FRIDA_WEAK_METHODS
from checks.anti_hooking import WEAK_DETECTION_METHODS
from checks.ssl_pinning import (
    SSLPinningCheck,
    _host_in_log,
    _is_pin_evidence_log,
)
from checks.static import vector_view
from tests.conftest import FakeShellDM


def test_emulator_context_terms_are_not_strong_threats():
    logcat = {"target_lines": [
        "10-20 21:00:00.000 123 123 I com.example.app: Build shows goldfish sensor",
        "10-20 21:00:00.000 123 123 I com.example.app: ro.kernel.qemu=0",
    ]}
    assert AntiEmulatorCheck._emulator_threat_lines(logcat) == []
    assert len(AntiEmulatorCheck._emulator_context_lines(logcat)) == 2
    # Explicit reaction remains a strong threat.
    high = {"target_lines": [
        "10-20 21:00:00.000 123 123 E com.example.app: emulator detected",
    ]}
    assert AntiEmulatorCheck._emulator_threat_lines(high)


def test_virtual_input_name_does_not_classify_physical_device():
    mapping = {
        'for f in /sys/class/input/*/name': (
            "gpio-keys\nvirtual-sensor-hub\nuinput\n"
        ),
        "ro.kernel.qemu": "",
        "ro.hardware": "qcom",
        "dumpsys sensorservice": "a\nb\nc\nd\ne\n",
        "settings get secure bluetooth_address": "a4:cf:12:d3:55:01",
        "/proc/cpuinfo": "Hardware: Qualcomm",
    }
    res = AntiEmulatorCheck(FakeShellDM(mapping)).check_emulator_files()
    assert res["detected"] is False


def test_weak_signal_lists_aligned_across_vectors():
    assert {"module_dir_scan", "fd_scan"} <= set(WEAK_DETECTION_METHODS)
    assert {
        "native_dir_scan", "native_fd_symlink_scan",
        "native_read_tracerpid", "native_pread_tracerpid",
    } <= set(FRIDA_WEAK_METHODS)


def test_dual_read_requires_common_address_range():
    from checks.anti_frida import DETECTION_SCRIPT
    from checks.anti_hooking import HOOK_DETECTION_SCRIPT

    for source in (DETECTION_SCRIPT, HOOK_DETECTION_SCRIPT):
        assert "commonRange" in source
        assert "ranges" in source
        assert "divergem na mesma faixa" in source


def test_ssl_broad_markers_are_not_pin_specific():
    assert not _is_pin_evidence_log(
        "WebViewClient.onReceivedSslError -> proceed() (api.example.com)"
    )
    assert not _is_pin_evidence_log(
        "Flutter ssl_verify_result -> X509_V_OK (api.example.com)"
    )
    assert _is_pin_evidence_log(
        "OkHttp CertificatePinner.check bypass (api.example.com)"
    )
    assert _host_in_log("api", "bypass (api.example.com)") is False
    assert _host_in_log("api.example.com", "bypass (api.example.com)") is True


def test_weak_static_dynamic_pin_evidence_is_promoted():
    profile = {
        "available": True,
        "engine": "asc",
        "package": "com.example.app",
        "vectors": {
            "pinning": {
                "present": True,
                "confidence": "low",
                "findings": [{
                    "vector": "pinning", "source": "asc", "kind": "class_ref",
                    "value": "libflutter.so", "evidence": "libflutter.so",
                    "confidence": "low", "label": "Flutter",
                }],
                "total": 1, "sources": ["asc"], "owners": {},
                "app_evidence": False,
            }
        },
        "coverage": {
            "pinning": {
                "bypass_hooks": [],
                "possible_gaps": ["possível checagem nativa (boringssl)"],
                "static_present": True,
            }
        },
        "errors": [],
    }
    check = SSLPinningCheck(mock.MagicMock(), mode="bypass")
    probe = {
        "success": True,
        "pin_bypassed": ["api.example.com"],
        "tls_host_seen": ["api.example.com"],
        "tls_observed": True,
        "intercepted_hosts": ["api.example.com"],
        "evidence_strength": "pin",
        "app_alive_at_end": True,
        "app_signals": [],
        "coverage_gaps": [],
    }
    with mock.patch.object(check, "attempt_bypass", return_value=probe):
        res = check.run_all("com.example.app", static_profile=profile)
    assert res["pinning_detected"] is True
    assert res["bypass_successful"] is True
    assert res["status_hint"] == "FALHOU"


def test_partial_profile_errors_reach_vector_view_and_result():
    profile = {
        "available": True,
        "engine": "asc",
        "package": "com.example.app",
        "vectors": {
            "pinning": {
                "present": False, "confidence": "none", "findings": [],
                "total": 0, "sources": [], "owners": {}, "app_evidence": False,
            }
        },
        "coverage": {"pinning": {"possible_gaps": []}},
        "errors": ["findrefs type okhttp3.CertificatePinner: timeout"],
    }
    view = vector_view(profile, "pinning")
    assert view["errors"] == profile["errors"]
    res = SSLPinningCheck(mock.MagicMock(), mode="detect").run_all(
        "com.example.app", static_profile=profile
    )
    assert res["static_errors"] == profile["errors"]
    assert res["static_analysis"]["errors"] == profile["errors"]


def test_emulator_file_probes_are_batched():
    dm = mock.MagicMock()
    dm.run_shell.return_value = {
        "ok": True, "rc": 0,
        "stdout": "/dev/qemu_pipe\n", "stderr": "",
    }
    check = AntiEmulatorCheck(dm)
    res = check.check_emulator_files()
    assert "/dev/qemu_pipe" in res["evidence"]
    commands = [call.args[0] for call in dm.run_shell.call_args_list]
    assert len(commands) == 2  # arquivos em lote + input names
    assert commands[0].count("ls ") >= 5
