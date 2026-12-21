"""Testes do check de anti-tampering (estático + sonda em memória)."""

from __future__ import annotations

from pathlib import Path
from unittest import mock

import pytest

from checks.anti_tampering import AntiTamperingCheck
from reporter import Reporter


class FakeDevice:
    """DeviceManager mínimo para os testes do check."""

    baseline = None
    logcat_mark = None


def _profile(present: bool = True, confidence: str = "high") -> dict:
    return {
        "available": True,
        "engine": "asc",
        "version": "0.1.2",
        "classes_count": 10,
        "vectors": {
            "tamper": {
                "present": present,
                "confidence": confidence,
                "findings": (
                    [
                        {
                            "kind": "method",
                            "evidence": "PackageManager.checkSignatures",
                            "owner": "app",
                        }
                    ]
                    if present
                    else []
                ),
                "owners": {"app": 1} if present else {},
                "app_evidence": present,
            }
        },
        "coverage": {"tamper": {"possible_gaps": []}},
    }


class TestStaticDetection:
    def test_uses_static_profile(self):
        check = AntiTamperingCheck(FakeDevice())
        result = check.detect_static(
            "com.example.app", static_profile=_profile()
        )
        assert result["tamper_detected"] is True
        assert result["static_detected"] is True
        assert result["confidence"] == "high"
        assert result["evidence"] == ["PackageManager.checkSignatures"]
        assert result["owners"] == {"app": 1}

    def test_generic_getpackageinfo_is_not_effective(self):
        """getPackageInfo(pkg, 0) genérico não é evidência de assinatura."""
        profile = _profile(present=True, confidence="low")
        profile["vectors"]["tamper"]["findings"] = [
            {
                "kind": "method_ref",
                "evidence": "PackageManager.getPackageInfo",
                "label": "leitura genérica de PackageInfo (não é assinatura)",
                "owner": "library",
            }
        ]
        profile["vectors"]["tamper"]["app_evidence"] = False
        result = AntiTamperingCheck(FakeDevice()).detect_static(
            "com.example.app", static_profile=profile
        )
        assert result["static_present"] is True
        assert result["static_detected"] is False
        assert result["tamper_detected"] is False
        assert result["probe_capability"] == "unknown"

    def test_signature_flags_are_effective(self):
        profile = _profile(present=True, confidence="high")
        profile["vectors"]["tamper"]["findings"] = [
            {
                "kind": "signature",
                "evidence": "PackageManager.GET_SIGNATURES",
                "label": "PackageManager.GET_SIGNATURES",
                "owner": "apk",
            }
        ]
        result = AntiTamperingCheck(FakeDevice()).detect_static(
            "com.example.app", static_profile=profile
        )
        assert result["static_detected"] is True
        assert result["probe_capability"] == "signature"

    def test_unsupported_technique_has_coverage_gap(self):
        profile = _profile(present=True, confidence="medium")
        profile["vectors"]["tamper"]["findings"] = [
            {
                "kind": "type_ref",
                "evidence": "java.security.MessageDigest",
                "label": "hash de integridade",
                "owner": "app",
            }
        ]
        result = AntiTamperingCheck(FakeDevice()).detect_static(
            "com.example.app", static_profile=profile
        )
        assert result["static_detected"] is True
        assert result["probe_capability"] == "unsupported"

    def test_without_profile_does_not_fall_back_to_raw_scan(self):
        result = AntiTamperingCheck(FakeDevice()).detect_static("com.example.app")
        assert result["tamper_detected"] is False
        assert result["static_detected"] is False
        assert result["static_present"] is False
        assert "ASC" in result["details"]

    def test_empty_profile_does_not_fall_back_to_apk(self):
        profile = _profile(present=False)
        profile["vectors"] = {}
        result = AntiTamperingCheck(FakeDevice()).detect_static(
            "com.example.app", static_profile=profile
        )
        assert result["tamper_detected"] is False
        assert result["static_present"] is False
        assert not result.get("error")

    def test_profile_weak_hash_is_not_effective(self):
        profile = _profile(present=True, confidence="low")
        profile["vectors"]["tamper"]["findings"] = [
            {
                "kind": "type_ref",
                "evidence": "java.security.MessageDigest",
                "label": "hash de conteúdo (contexto)",
                "confidence": "low",
                "owner": "library",
            }
        ]
        profile["vectors"]["tamper"]["app_evidence"] = False
        result = AntiTamperingCheck(FakeDevice()).detect_static(
            "com.example.app", static_profile=profile
        )
        assert result["static_present"] is True
        assert result["static_detected"] is False
        assert result["tamper_detected"] is False


class TestMemoryProbe:
    def _check(self) -> AntiTamperingCheck:
        return AntiTamperingCheck(FakeDevice())

    def test_tamper_crash_means_detected(self, monkeypatch):
        check = self._check()
        monkeypatch.setattr(
            check,
            "_phase",
            lambda package, window, tamper: {
                "app_alive": not tamper,
                "tamper_installed": tamper,
                "messages": [
                    "hook-installed:2",
                    "signature-read:checkSignatures",
                ] if tamper else [],
                "failure": {
                    "kind": "rasp_reaction",
                    "is_rasp": True,
                } if tamper else {"kind": "unknown", "is_rasp": False},
                "error": None,
            },
        )
        result = check.probe_in_memory("com.example.app", window=1)
        assert result["tamper_detected"] is True
        assert result["bypass_successful"] is False

    def test_tamper_unclassified_death_is_inconclusive(self, monkeypatch):
        check = self._check()
        monkeypatch.setattr(
            check,
            "_phase",
            lambda package, window, tamper: {
                "app_alive": True if not tamper else False,
                "tamper_installed": tamper,
                "messages": [
                    "hook-installed:2",
                    "signature-read:getPackageInfo",
                ] if tamper else [],
                "failure": {
                    "kind": "instrumentation_crash",
                    "is_rasp": False,
                } if tamper else {"kind": "unknown", "is_rasp": False},
                "error": None,
            },
        )
        result = check.probe_in_memory("com.example.app", window=1)
        assert result["tamper_detected"] is None
        assert result["bypass_successful"] is None
        assert "sem reação RASP" in result["skipped_reason"]

    def test_tamper_unknown_liveness_is_inconclusive(self, monkeypatch):
        check = self._check()
        monkeypatch.setattr(
            check,
            "_phase",
            lambda package, window, tamper: {
                "app_alive": True if not tamper else None,
                "tamper_installed": tamper,
                "messages": [
                    "hook-installed:2",
                    "signature-read:getPackageInfo",
                ] if tamper else [],
                "failure": {"kind": "unknown", "is_rasp": False},
                "error": None,
            },
        )
        result = check.probe_in_memory("com.example.app", window=1)
        assert result["tamper_detected"] is None
        assert result["bypass_successful"] is None
        assert "liveness" in result["skipped_reason"]

    def test_surviving_tamper_is_vulnerable(self, monkeypatch):
        check = self._check()
        monkeypatch.setattr(
            check,
            "_phase",
            lambda package, window, tamper: {
                "app_alive": True,
                "tamper_installed": tamper,
                "messages": [
                    "hook-installed:2",
                    "signature-read:getPackageInfo",
                ] if tamper else [],
                "failure": {"kind": "unknown", "is_rasp": False},
                "error": None,
            },
        )
        result = check.probe_in_memory("com.example.app", window=1)
        assert result["tamper_detected"] is False
        assert result["bypass_successful"] is True

    def test_control_death_is_inconclusive(self, monkeypatch):
        check = self._check()
        monkeypatch.setattr(
            check,
            "_phase",
            lambda package, window, tamper: {
                "app_alive": False,
                "tamper_installed": False,
                "messages": [],
                "error": None,
            },
        )
        result = check.probe_in_memory("com.example.app", window=1)
        assert result["tamper_detected"] is None
        assert result["bypass_successful"] is None

    def test_probe_not_installed_is_inconclusive(self, monkeypatch):
        check = self._check()

        def phase(package, window, tamper):
            return {
                "app_alive": True,
                "tamper_installed": not tamper,
                "messages": [],
                "error": None,
            }

        monkeypatch.setattr(check, "_phase", phase)
        result = check.probe_in_memory("com.example.app", window=1)
        assert result["tamper_detected"] is None
        assert "não exercitou" in result["skipped_reason"]


class TestRunAll:
    def _check(self, monkeypatch, dynamic=None, static=True):
        check = AntiTamperingCheck(FakeDevice())
        monkeypatch.setattr(
            check,
            "detect_static",
            lambda *a, **k: {
                "tamper_detected": static,
                "static_detected": static,
                "types": ["method"],
                "evidence": ["PackageManager.checkSignatures"] if static else [],
                "confidence": "high" if static else "none",
                "owners": {},
                "app_evidence": static,
                "asc": {"engine": "asc"} if static else None,
                "details": "",
            },
        )
        if dynamic is not None:
            monkeypatch.setattr(check, "probe_in_memory", lambda *a, **k: dynamic)
        return check

    def test_bypass_won(self, monkeypatch):
        check = self._check(
            monkeypatch,
            dynamic={
                "tamper_detected": False,
                "bypass_successful": True,
                "probe_method": "frida",
                "control_alive": True,
                "tamper_alive": True,
                "details": "app sobreviveu",
            },
        )
        result = check.run_all(
            static_profile=_profile(), package_name="com.example.app"
        )
        assert result["status_hint"] == "FALHOU"
        assert result["bypass_successful"] is True
        assert result["protection_detected"] is True

    def test_detection_resisted(self, monkeypatch):
        check = self._check(
            monkeypatch,
            dynamic={
                "tamper_detected": True,
                "bypass_successful": False,
                "probe_method": "frida",
                "control_alive": True,
                "tamper_alive": False,
                "details": "app morreu",
            },
        )
        result = check.run_all(
            static_profile=_profile(), package_name="com.example.app"
        )
        assert result["status_hint"] == "OK"
        assert result["tamper_detected"] is True
        assert result["app_detection"]["detected"] is True

    def test_detect_mode_skips_probe(self, monkeypatch):
        check = self._check(monkeypatch)
        check.mode = "detect"
        result = check.run_all(
            static_profile=_profile(), package_name="com.example.app"
        )
        assert result["bypass_successful"] is None
        assert result["status_hint"] == "SKIP"
        assert "modo detect" in result["bypass_skipped_reason"]

    def test_static_method_skips_probe(self, monkeypatch):
        check = self._check(monkeypatch)
        check.method = "static"
        result = check.run_all(
            static_profile=_profile(), package_name="com.example.app"
        )
        assert result["bypass_successful"] is None
        assert "método static" in result["bypass_skipped_reason"]

    def test_generic_getpackageinfo_only_is_skip_not_failure(self, monkeypatch):
        """App limpo com getPackageInfo genérico não pode dar FALHOU."""
        check = self._check(
            monkeypatch,
            static=False,
            dynamic={
                "tamper_detected": None,
                "bypass_successful": None,
                "probe_method": "module",
                "control_alive": True,
                "tamper_alive": True,
                "skipped_reason": (
                    "sonda de tamper não exercitou a checagem de assinatura"
                ),
            },
        )
        check.detect_static = lambda *a, **k: {
            "tamper_detected": False,
            "static_detected": False,
            "static_present": True,
            "types": ["method_ref"],
            "evidence": ["PackageManager.getPackageInfo"],
            "confidence": "low",
            "owners": {"library": 1},
            "app_evidence": False,
            "probe_capability": "unknown",
            "asc": {"engine": "asc"},
            "details": "apenas indícios fracos",
        }
        result = check.run_all(
            static_profile=_profile(present=False),
            package_name="com.example.app",
        )
        assert result["status_hint"] == "SKIP"
        assert result["bypass_successful"] is not True
        assert result["static_detected"] is False
        assert "não exercitou" in result["bypass_skipped_reason"]

    def test_unsupported_static_technique_is_not_bypass(self, monkeypatch):
        """MessageDigest isolado não pode virar FALHOU da sonda de assinatura."""
        check = self._check(
            monkeypatch,
            static=True,
            dynamic={
                "tamper_detected": False,
                "bypass_successful": True,
                "probe_method": "frida",
                "control_alive": True,
                "tamper_alive": True,
                "details": "app sobreviveu",
            },
        )
        check.detect_static = lambda *a, **k: {
            "tamper_detected": True,
            "static_detected": True,
            "static_present": True,
            "types": ["type_ref"],
            "evidence": ["java.security.MessageDigest"],
            "confidence": "medium",
            "owners": {"app": 1},
            "app_evidence": True,
            "probe_capability": "unsupported",
            "coverage_gaps": [],
            "asc": {"engine": "asc"},
            "details": "",
        }
        result = check.run_all(
            static_profile=_profile(), package_name="com.example.app"
        )
        assert result["status_hint"] == "SKIP"
        assert result["bypass_successful"] is None
        assert result["coverage_gap"]
        assert result["app_detection"]["observation_status"] == "inconclusive"


class TestReporter:
    def _report(self, result: dict) -> dict:
        reporter = Reporter(
            device_info={"serial": "SER"},
            package_name="com.example.app",
        )
        reporter.collect("anti_tampering", result)
        return reporter.generate_json()["summary"]["anti_tampering"]

    def test_detected_and_resisted(self):
        summary = self._report(
            {
                "tamper_detected": True,
                "static_detected": True,
                "bypass_successful": False,
                "bypass_method": "frida",
                "static_analysis": {"engine": "asc", "owners": {"app": 1}},
            }
        )
        assert summary["status"] == "OK"
        assert summary["detection"]["status"] == "detected"
        assert summary["bypass"]["status"] == "resisted"
        assert summary["tamper_detected"] is True

    def test_survived_is_bypass_won(self):
        summary = self._report(
            {
                "tamper_detected": False,
                "static_detected": True,
                "bypass_successful": True,
                "bypass_method": "frida",
                "static_analysis": {"engine": "asc"},
            }
        )
        assert summary["status"] == "FALHOU"
        assert summary["detection"]["status"] == "not_detected"
        assert summary["bypass"]["status"] == "bypassed"

    def test_static_only_is_skipped(self):
        summary = self._report(
            {
                "tamper_detected": None,
                "static_detected": True,
                "bypass_successful": None,
                "status_hint": "SKIP",
                "bypass_skipped_reason": "modo detect: sonda dinâmica não executada",
                "static_analysis": {"engine": "asc"},
            }
        )
        assert summary["status"] == "SKIP"
        assert summary["detection"]["status"] == "indicated"
        assert summary["bypass"]["status"] == "not_exercised"
        assert summary["skip_reason"]

    def test_without_evidence_is_not_applicable_bypass(self):
        summary = self._report(
            {
                "tamper_detected": None,
                "static_detected": False,
                "bypass_successful": None,
                "status_hint": "SKIP",
            }
        )
        assert summary["status"] == "SKIP"
        assert summary["detection"]["status"] == "inconclusive"
        assert summary["bypass"]["status"] == "not_applicable"


class FakeModuleManager:
    """Gerenciador de módulo mínimo para os testes da fase module."""

    def __init__(self, mode_results):
        self.mode_results = mode_results

    def detect(self):
        return {"available": True}

    def run_phase(self, config, window=12, interact=False):
        result = self.mode_results[config.tamper]
        return {"ok": True, "run": result, "error": None}


class TestModuleProbe:
    def test_uses_module_and_detects_tamper(self):
        manager = FakeModuleManager({
            "observe": {
                "app_alive_at_end": True,
                "observed": [
                    {"method": "signature-read:getPackageInfo",
                     "detail": "com.example.app"}
                ],
                "neutralized": [],
                "probes": [
                    {"method": "probe-installed", "detail": "hook-installed:2"}
                ],
                "module_ready": True,
            },
            "bypass": {
                "app_alive_at_end": False,
                "observed": [],
                "neutralized": [
                    {"method": "signature-read:getPackageInfo",
                     "detail": "com.example.app"},
                    {"method": "tamper-applied:getPackageInfo",
                     "detail": "com.example.app"}
                ],
                "probes": [
                    {"method": "probe-installed", "detail": "hook-installed:2"}
                ],
                "failure": {"kind": "rasp_reaction", "is_rasp": True},
                "module_ready": True,
            },
        })
        check = AntiTamperingCheck(FakeDevice(), xposed=manager)
        result = check.probe_in_memory("com.example.app", window=1)
        assert result["probe_method"] == "module"
        assert result["tamper_detected"] is True
        assert result["bypass_successful"] is False
        assert result["control_alive"] is True

    def test_surviving_module_tamper_is_vulnerable(self):
        manager = FakeModuleManager({
            "observe": {
                "app_alive_at_end": True,
                "observed": [{"method": "signature-read:getPackageInfo",
                              "detail": "x"}],
                "neutralized": [],
                "probes": [
                    {"method": "probe-installed", "detail": "hook-installed:2"}
                ],
                "module_ready": True,
            },
            "bypass": {
                "app_alive_at_end": True,
                "observed": [],
                "neutralized": [
                    {"method": "signature-read:getPackageInfo", "detail": "x"},
                    {"method": "tamper-applied:getPackageInfo", "detail": "x"}
                ],
                "probes": [
                    {"method": "probe-installed", "detail": "hook-installed:2"}
                ],
                "module_ready": True,
            },
        })
        check = AntiTamperingCheck(FakeDevice(), xposed=manager)
        result = check.probe_in_memory("com.example.app", window=1)
        assert result["probe_method"] == "module"
        assert result["tamper_detected"] is False
        assert result["bypass_successful"] is True

    def test_generic_getpackageinfo_is_not_exercised(self):
        """Um getPackageInfo genérico observado não conta como assinatura."""
        manager = FakeModuleManager({
            "observe": {
                "app_alive_at_end": True,
                "observed": [{"method": "getPackageInfo", "detail": "x"}],
                "neutralized": [],
                "probes": [
                    {"method": "probe-installed", "detail": "hook-installed:2"}
                ],
                "module_ready": True,
            },
            "bypass": {
                "app_alive_at_end": True,
                "observed": [],
                "neutralized": [{"method": "getPackageInfo", "detail": "x"}],
                "probes": [
                    {"method": "probe-installed", "detail": "hook-installed:2"}
                ],
                "module_ready": True,
            },
        })
        check = AntiTamperingCheck(FakeDevice(), xposed=manager)
        result = check.probe_in_memory("com.example.app", window=1)
        assert result["tamper_detected"] is None
        assert result["bypass_successful"] is None
        assert "não exercitou" in result["skipped_reason"]

    def test_module_without_signature_access_is_inconclusive(self):
        manager = FakeModuleManager({
            "observe": {
                "app_alive_at_end": True,
                "observed": [],
                "neutralized": [],
                "probes": [
                    {"method": "probe-installed", "detail": "hook-installed:2"}
                ],
                "module_ready": True,
            },
            "bypass": {
                "app_alive_at_end": True,
                "observed": [],
                "neutralized": [],
                "probes": [
                    {"method": "probe-installed", "detail": "hook-installed:2"}
                ],
                "module_ready": True,
            },
        })
        check = AntiTamperingCheck(FakeDevice(), xposed=manager)
        result = check.probe_in_memory("com.example.app", window=1)
        assert result["tamper_detected"] is None
        assert "não exercitou" in result["skipped_reason"]

    def test_module_evidence_overrides_missing_ready(self):
        manager = FakeModuleManager({
            "observe": {
                "app_alive_at_end": True,
                "observed": [{"method": "signature-read:getPackageInfo",
                              "detail": "x"}],
                "neutralized": [],
                "probes": [
                    {"method": "probe-installed", "detail": "hook-installed:2"}
                ],
                "module_ready": False,
                "error": "o módulo não foi carregado",
            },
            "bypass": {
                "app_alive_at_end": True,
                "observed": [],
                "neutralized": [
                    {"method": "signature-read:getPackageInfo", "detail": "x"},
                    {"method": "tamper-applied:getPackageInfo", "detail": "x"}
                ],
                "probes": [
                    {"method": "probe-installed", "detail": "hook-installed:2"}
                ],
                "module_ready": False,
                "error": "o módulo não foi carregado",
            },
        })
        check = AntiTamperingCheck(FakeDevice(), xposed=manager)
        result = check.probe_in_memory("com.example.app", window=1)
        assert result["bypass_successful"] is True


class TestRepackIntegration:
    def test_repack_result_maps_to_two_verdicts(self, monkeypatch):
        check = AntiTamperingCheck(
            FakeDevice(), method="repack", allow_reinstall=True
        )
        monkeypatch.setattr(
            check, "detect_static",
            lambda *a, **k: {
                "tamper_detected": True,
                "static_detected": True,
                "types": ["method"],
                "evidence": ["checkSignatures"],
                "confidence": "high",
                "owners": {"app": 1},
                "app_evidence": True,
                "asc": {"engine": "asc"},
                "details": "",
            },
        )
        monkeypatch.setattr(
            "checks.tamper_repack.RepackTester.run",
            lambda self: {
                "tamper_detected": True,
                "bypass_successful": False,
                "probe_method": "repack",
                "status_hint": "OK",
                "verdict_reason": "conteúdo alterado bloqueado",
                "control_alive": True,
                "tamper_alive": False,
                "observations": {
                    "original": {"label": "original", "usable": True},
                    "resigned": {"label": "resigned", "usable": True},
                    "asset": {"label": "asset", "usable": False},
                },
            },
        )
        result = check.run_all(
            static_profile=_profile(), package_name="com.example.app"
        )
        assert result["status_hint"] == "OK"
        assert result["bypass_method"] == "repack"
        assert result["tamper_detected"] is True
        assert result["bypass_successful"] is False
        assert result["app_detection"]["variants_detected"] == ["asset"]


def test_execution_log_includes_repack_controls():
    reporter = Reporter(
        device_info={"serial": "SER"},
        package_name="com.example.app",
    )
    reporter.collect("anti_tampering", {
        "tamper_detected": False,
        "static_detected": True,
        "bypass_successful": True,
        "bypass_method": "repack",
        "status_hint": "FALHOU",
        "bypass_details": {
            "probe_method": "repack",
            "observations": {
                "original": {"label": "original", "alive": True,
                             "foreground": True, "usable": True},
                "resigned": {"label": "resigned", "alive": True,
                             "foreground": True, "usable": True},
                "asset": {"label": "asset", "alive": True,
                          "foreground": True, "usable": True},
            },
        },
    })
    doc = reporter.generate_json()
    repack_steps = [
        step for step in doc["execution_log"]
        if step["check"] == "anti_tampering" and step["phase"] == "repack"
    ]
    assert len(repack_steps) == 3
    assert {step["action"] for step in repack_steps} == {
        "Observar o APK original",
        "Instalar o controle re-assinado sem alteração",
        "Instalar variante com asset marcador",
    }


def test_probe_sources_cover_modern_signature_apis():
    """A sonda só trata assinaturas e cobre as APIs modernas."""
    root = Path(__file__).resolve().parents[1]
    probe = (root / "scripts" / "tamper_probe.js").read_text(encoding="utf-8")
    shield = (
        root / "instrumentation" / "xposed" / "src" / "com" / "raspilot"
        / "module" / "TamperShield.java"
    ).read_text(encoding="utf-8")

    for token in (
        "GET_SIGNATURES",
        "GET_SIGNING_CERTIFICATES",
        "signingInfo",
        "getPackageInfoAsUser",
        "getPackageArchiveInfo",
        "getInstalledPackages",
        "getInstalledApplications",
        "checkSignatures",
        "signature-read:",
        "hook-installed:",
    ):
        assert token in probe, token

    for token in (
        "GET_SIGNATURES",
        "GET_SIGNING_CERTIFICATES",
        "signingInfo",
        "getPackageInfoAsUser",
        "getPackageArchiveInfo",
        "getInstalledPackages",
        "signature-read:",
        "probe-installed",
    ):
        assert token in shield, token

    # O caminho antigo — reportar qualquer getPackageInfo como alterado —
    # não pode voltar.
    assert "getPackageInfo signatures -> alterado" not in probe
    assert "getPackageInfo hookado" not in probe
