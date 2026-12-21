"""Contract tests for the revived detection channels (#7)."""

from __future__ import annotations

from pathlib import Path

from checks import anti_tampering, ssl_pinning
from checks.anti_tampering import AntiTamperingCheck

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"


def _read(name: str) -> str:
    return (SCRIPTS / name).read_text(encoding="utf-8")


def test_emulator_verdict_specs_use_class_method_syntax():
    from tests.test_bypass_js import _replacements
    from script_loader import render_script

    source = render_script(_read("emulator_spoof.js"), _replacements())
    start = source.index("var EMU_VERDICT_SPECS")
    block = source[start:source.index("];", start)]
    specs = [line for line in block.splitlines() if "!onEmulator" in line or "!isEmulator" in line or "!checkEmulator" in line]
    assert specs, "specs de veredito ausentes"
    for line in block.splitlines():
        if "'" in line and "*/" in line:
            assert "!" in line, line
    assert "hookedVerdictMethods" in source
    assert "if (hookedVerdictMethods[methodKey])" in source


def test_ssl_bypass_pin_channels_and_dead_nsc_hooks():
    source = _read("ssl_bypass.js")
    assert "certificatePinnerHasPins" in source
    assert "if (certificatePinnerHasPins(self, host))" in source
    assert "nscManagerHasPins" in source
    assert "pinSetHasPins" in source
    assert "SSL_set_custom_verify" in source
    assert "RASPILOT_STRONG_PIN" in source
    # Os métodos hipotéticos do NSC não existem no AOSP.
    assert "getPinSetForHostname" not in source
    assert "isPinSetForHostname" not in source


def test_proxy_script_concrete_selector_hook_exists():
    source = _read("proxy_bypass.js")
    assert "hookConcreteSelector" in source
    assert "ProxySelector.getDefault" in source
    assert "ProxySelector.setDefault" in source
    assert "ProxySelector.select.overload('java.net.URI').implementation" not in source
    assert "hasRealProxyList" in source


def test_tamper_probe_requires_applied_confirmation():
    source = _read("tamper_probe.js")
    assert "tamper-applied:" in source
    assert "falha ao confirmar alteracao de assinaturas" in source
    # ApplicationInfo não carrega assinaturas; não pode gerar signature-read.
    assert "handleApplicationList" in source
    start = source.index("function handleApplicationList")
    block = source[start:source.index("\nfunction hookMethod", start)]
    assert "signature-read:" not in block


def test_python_tamper_requires_tamper_applied_event(tmp_path, monkeypatch):
    # Caminho Frida: hook instalado + signature-read sem tamper-applied não
    # pode marcar a sonda como exercitada.
    class FakeDevice:
        baseline = None
        logcat_mark = None

    check = AntiTamperingCheck(FakeDevice(), method="frida")
    control = {
        "app_alive": True, "tamper_installed": False,
        "hook_installed": True, "signature_read": False,
        "tamper_applied": False, "sham": True,
        "messages": [], "failure": {}, "logcat": {}, "error": None,
    }
    tamper_without = {
        "app_alive": True, "tamper_installed": False,
        "hook_installed": True, "signature_read": True,
        "tamper_applied": False, "sham": False,
        "messages": ["hook-installed:2", "signature-read:getPackageInfo"],
        "failure": {}, "logcat": {}, "error": None,
    }
    phases = iter([control, tamper_without])
    monkeypatch.setattr(check, "_phase", lambda *a, **k: next(phases))
    result = check.probe_in_memory("com.example.app", window=1)
    assert result["bypass_successful"] is None
    assert "não exercitou" in result["skipped_reason"]

    phases = iter([
        control,
        {
            **tamper_without,
            "tamper_installed": True,
            "tamper_applied": True,
            "messages": [
                "hook-installed:2", "tamper-applied:getPackageInfo",
                "signature-read:getPackageInfo",
            ],
        },
    ])
    monkeypatch.setattr(check, "_phase", lambda *a, **k: next(phases))
    result = check.probe_in_memory("com.example.app", window=1)
    assert result["bypass_successful"] is True


def test_emulator_hot_hooks_caller_and_telephony_arity():
    source = _read("emulator_spoof.js")
    start = source.index("function hookNativeStringSearch")
    block = source[start:source.index("// Descritores abertos", start)]
    assert "raspilotCallerIsAppCode" in block
    assert "orig.apply(this, callArgs)" in source


def test_cleanup_dead_markers_and_contracts():
    from checks.anti_frida import DETECTION_SCRIPT, FRIDA_WEAK_METHODS
    from checks.anti_hooking import HOOK_DETECTION_SCRIPT
    from checks.ssl_pinning import EVIDENCE_MARKERS

    assert "getdetections" not in DETECTION_SCRIPT
    assert "FRIDA_PORTS_HEX" not in open(
        ROOT / "checks" / "anti_frida.py", encoding="utf-8"
    ).read()
    assert "ignorado" not in EVIDENCE_MARKERS
    proc = _read("proc_filter.js")
    assert "if (n >= 0 || n === -1)" not in proc
    frida_bypass = _read("anti_frida_bypass.js")
    assert "containsToken(lower, FRIDA_THREADS[i])" in frida_bypass
    assert "divergem na mesma faixa" in DETECTION_SCRIPT
    assert "divergem na mesma faixa" in HOOK_DETECTION_SCRIPT
    ssl_bypass = _read("ssl_bypass.js")
    assert "25000" not in ssl_bypass
    assert "15000" not in ssl_bypass
    assert "module_dir_scan" in __import__(
        "checks.anti_hooking", fromlist=["WEAK_DETECTION_METHODS"]
    ).WEAK_DETECTION_METHODS
