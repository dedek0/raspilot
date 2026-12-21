"""Testes do Reporter — schema JSON, semântica de status e HTML."""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone

import pytest

from device_manager import TOOL_NAME, TOOL_VERSION
from reporter import SCHEMA_VERSION, Reporter

DEVICE = {
    "serial": "EMULATOR01",
    "model": "sdk_gphone64_x86_64",
    "android_version": "14",
    "sdk": "34",
    "abi": "x86_64",
    "is_rooted_shell": False,
}

# Resultados fixture por check (cenário: root sim, frida sim, emulador sim, ssl bypassou).
RESULTS = {
    "anti_root": {
        "is_rooted": True,
        "confidence": "high",
        "positive_vectors": ["magisk"],
        "checks": {"magisk": {"detected": True, "evidence": ["package: com.topjohnwu.magisk"]}},
        "timestamp": "2026-10-14T12:00:00+00:00",
    },
    "anti_frida": {
        "vulnerable": True,
        "frida_present": True,
        "frida_pid": 1234,
        "checks": {"frida_processes": {"detected": True}},
        "app_detection": {"detection_methods_found": [], "vulnerable": True},
        "timestamp": "2026-10-14T12:00:01+00:00",
    },
    "anti_emulator": {
        "protection_detected": True,
        "bypass_successful": False,
        "device_is_emulator": False,
        "emulator_type": None,
        "checks": {},
        "timestamp": "2026-10-14T12:00:02+00:00",
    },
    "ssl_pinning": {
        "pinning_detected": True,
        "pinning_type": "okhttp",
        "bypass_successful": True,
        "evidence": ["[okhttp] CertificatePinner"],
        "bypass_details": {"success": True, "intercepted_hosts": ["api.x.com"]},
        "timestamp": "2026-10-14T12:00:03+00:00",
    },
    "anti_hooking": {
        "protection_detected": True,
        "bypass_successful": True,
        "hook_frameworks_present": True,
        "checks": {"hook_framework_packages": {"detected": False}},
        "static_detection": {"static_detected": True, "primary": "xposed"},
        "app_detection": {"detected": True, "strong_signals": ["Class.forName: XposedBridge"]},
        "bypass_details": {"success": True, "effective_logs": ["neutralizado: Class.forName -> null"]},
        "timestamp": "2026-10-14T12:00:04+00:00",
    },
}


def _reporter() -> Reporter:
    """Monta um Reporter fixo com os resultados fixture."""
    rep = Reporter(device_info=DEVICE, package_name="com.example.app")
    rep.timestamp = datetime(2026, 10, 14, 12, 0, 0, tzinfo=timezone.utc)
    for name, result in RESULTS.items():
        rep.collect(name, result)
    return rep


class TestGenerateJson:
    """Schema do relatório JSON."""

    def test_schema_snapshot(self):
        """O documento segue o schema esperado (metadata, summary, log, details)."""
        doc = _reporter().generate_json()
        assert set(doc) == {"metadata", "summary", "execution_log", "details"}
        assert doc["metadata"] == {
            "schema_version": SCHEMA_VERSION,
            "tool_name": TOOL_NAME,
            "tool_version": TOOL_VERSION,
            "timestamp": "2026-10-14T12:00:00+00:00",
            "device": DEVICE,
            "package": "com.example.app",
        }
        summary = doc["summary"]
        assert set(summary) == set(RESULTS)
        assert summary["anti_root"]["status"] == "FALHOU"
        assert summary["anti_frida"]["status"] == "FALHOU"
        assert summary["anti_emulator"]["status"] == "OK"
        assert summary["anti_hooking"]["status"] == "FALHOU"
        assert summary["ssl_pinning"]["status"] == "FALHOU"

        detection_statuses = {
            "detected", "indicated", "suspected", "not_detected",
            "inconclusive", "not_applicable", "error",
        }
        bypass_statuses = {
            "bypassed", "resisted", "not_exercised",
            "not_applicable", "error",
        }
        for name, item in summary.items():
            assert {"status", "detection", "bypass"} <= set(item), name
            assert item["detection"]["status"] in detection_statuses
            assert item["bypass"]["status"] in bypass_statuses
            assert item["detection"]["label"]
            assert item["bypass"]["label"]

        # Os dois vereditos são independentes: a detecção pode ter sido
        # observada e o bypass pode ter vencido (ou não ter sido exercitado).
        assert summary["anti_hooking"]["detection"]["status"] == "detected"
        assert summary["anti_hooking"]["bypass"]["status"] == "bypassed"
        assert summary["ssl_pinning"]["detection"]["status"] == "detected"
        assert summary["ssl_pinning"]["bypass"]["status"] == "bypassed"
        assert summary["anti_frida"]["detection"]["status"] == "not_detected"
        assert summary["anti_root"]["detection"]["status"] == "inconclusive"
        assert doc["details"] == RESULTS
        # A trilha cobre todos os checks e sempre termina em um veredito
        # com o status reportado.
        assert {step["check"] for step in doc["execution_log"]} == set(RESULTS)
        verdicts = [
            step for step in doc["execution_log"] if step["phase"] == "verdict"
        ]
        assert len(verdicts) == len(RESULTS)
        assert all(step.get("reported_status") for step in verdicts)

    def test_json_serializable(self):
        """O documento é 100% serializável em JSON."""
        doc = _reporter().generate_json()
        parsed = json.loads(json.dumps(doc))
        assert parsed["metadata"]["package"] == "com.example.app"

    def test_execution_log_has_attempt_find_and_report(self):
        """A trilha registra tentativa, achado e status reportado."""
        doc = _reporter().generate_json()
        hook = [s for s in doc["execution_log"] if s["check"] == "anti_hooking"]
        assert any(s["phase"] == "static" for s in hook)
        assert any(s["phase"] == "detection" for s in hook)
        assert any(s["phase"] == "bypass" for s in hook)
        verdict = [s for s in hook if s["phase"] == "verdict"][0]
        assert verdict["reported_status"] == "FALHOU"
        assert "bypass_successful=True" in verdict["details"]
        # A evidência real do bypass está na etapa de bypass, não só no
        # veredito.
        bypass = [s for s in hook if s["phase"] == "bypass"][0]
        assert bypass["outcome"] == "success"
        assert bypass["evidence"]

    def test_execution_log_marks_skip_and_error(self):
        """Checks pulados/errados têm etapa explícita na trilha."""
        rep = Reporter(device_info=DEVICE, package_name="pkg")
        rep.collect("ssl_pinning", {"skipped": True})
        rep.collect("anti_root", {"error": "adb offline"})
        log = rep.generate_json()["execution_log"]
        ssl = [s for s in log if s["check"] == "ssl_pinning"][0]
        root = [s for s in log if s["check"] == "anti_root"][0]
        assert ssl["outcome"] == "skipped" and ssl["reported_status"] == "SKIP"
        assert root["outcome"] == "error" and root["reported_status"] == "ERROR"
        assert "adb offline" in root["details"]

    def test_execution_log_reflects_demoted_bypass(self):
        """Bypass bruto bem-sucedido pode ser reportado como inconclusivo.

        O check rebaixa o bypass quando nenhuma checagem decisiva foi
        exercitada; a trilha precisa refletir o que foi reportado, e não
        apenas o retorno da camada de bypass.
        """
        rep = Reporter(device_info=DEVICE, package_name="pkg")
        rep.collect("anti_emulator", {
            "protection_detected": True,
            "bypass_successful": None,
            "bypass_skipped_reason": (
                "bypass não exercitado: a proteção foi vista apenas no APK "
                "e nenhuma consulta a canal decisivo ocorreu"
            ),
            "bypass_details": {
                "success": True,
                "masked_channels": [],
                "exposed_channels": ["TelephonyManager.getNetworkOperatorName: Android"],
                "app_alive_at_end": True,
            },
        })
        log = rep.generate_json()["execution_log"]
        bypass = [s for s in log if s["phase"] == "bypass"][0]
        assert bypass["outcome"] == "inconclusive"
        assert "canal decisivo" in bypass["details"]
        verdict = [s for s in log if s["phase"] == "verdict"][0]
        assert verdict["reported_status"] == "SKIP"

    def test_status_ok_when_protection_wins(self):
        """Anti-frida que bloqueou o Frida => status OK."""
        rep = Reporter(device_info=DEVICE, package_name="pkg")
        rep.collect("anti_frida", {"vulnerable": False, "frida_present": True})
        summary = rep.generate_json()["summary"]
        assert summary["anti_frida"]["status"] == "OK"

    def test_status_anti_emulator(self):
        """Sem proteção => N/A com motivo; proteção que resiste => OK."""
        rep = Reporter(device_info=DEVICE, package_name="pkg")
        rep.collect("anti_emulator", {"protection_detected": False})
        summary = rep.generate_json()["summary"]["anti_emulator"]
        assert summary["status"] == "N/A"
        assert summary["skip_reason"]

        rep2 = Reporter(device_info=DEVICE, package_name="pkg")
        rep2.collect("anti_emulator", {
            "protection_detected": True,
            "bypass_successful": False,
        })
        assert rep2.generate_json()["summary"]["anti_emulator"]["status"] == "OK"

    def test_status_anti_emulator_bypass_won(self):
        """Proteção existe, mas o bypass venceu => FALHOU."""
        rep = Reporter(device_info=DEVICE, package_name="pkg")
        rep.collect("anti_emulator", {
            "protection_detected": True,
            "bypass_successful": True,
        })
        assert rep.generate_json()["summary"]["anti_emulator"]["status"] == "FALHOU"

    def test_status_anti_emulator_bypass_not_evaluated(self):
        """Proteção existe, bypass não avaliado => SKIP (não OK)."""
        rep = Reporter(device_info=DEVICE, package_name="pkg")
        rep.collect("anti_emulator", {
            "protection_detected": True,
            "bypass_successful": None,
            "bypass_skipped_reason": "modo detect: bypass não executado",
        })
        summary = rep.generate_json()["summary"]["anti_emulator"]
        assert summary["status"] == "SKIP"
        assert "detect" in summary["skip_reason"]

    def test_status_error_when_check_fails(self):
        """Check com error => status ERROR."""
        rep = Reporter(device_info=DEVICE, package_name="pkg")
        rep.collect("anti_root", {"error": "adb offline"})
        assert rep.generate_json()["summary"]["anti_root"]["status"] == "ERROR"

    def test_status_skip(self):
        """Check pulado => status SKIP."""
        rep = Reporter(device_info=DEVICE, package_name="pkg")
        rep.collect("ssl_pinning", {"skipped": True})
        assert rep.generate_json()["summary"]["ssl_pinning"]["status"] == "SKIP"

    def test_ssl_na_when_no_pinning(self):
        """Sem pinning (bypass None) => status N/A."""
        rep = Reporter(device_info=DEVICE, package_name="pkg")
        rep.collect("ssl_pinning", {
            "pinning_detected": False, "pinning_type": "none",
            "bypass_successful": None,
        })
        assert rep.generate_json()["summary"]["ssl_pinning"]["status"] == "N/A"

    def test_status_anti_hooking(self):
        """Sem proteção => N/A; bypassou => FALHOU; resistiu => OK."""
        rep = Reporter(device_info=DEVICE, package_name="pkg")
        rep.collect("anti_hooking", {
            "protection_detected": False, "bypass_successful": None,
        })
        summary = rep.generate_json()["summary"]["anti_hooking"]
        assert summary["status"] == "N/A"
        assert summary["skip_reason"]

        rep2 = Reporter(device_info=DEVICE, package_name="pkg")
        rep2.collect("anti_hooking", {
            "protection_detected": True, "bypass_successful": False,
        })
        assert rep2.generate_json()["summary"]["anti_hooking"]["status"] == "OK"

        rep3 = Reporter(device_info=DEVICE, package_name="pkg")
        rep3.collect("anti_hooking", {
            "protection_detected": True, "bypass_successful": True,
        })
        assert rep3.generate_json()["summary"]["anti_hooking"]["status"] == "FALHOU"

        # Proteção presente com bypass não avaliado é etapa que não rodou
        # (SKIP), e não ausência de aplicabilidade (N/A).
        rep4 = Reporter(device_info=DEVICE, package_name="pkg")
        rep4.collect("anti_hooking", {
            "protection_detected": True, "bypass_successful": None,
        })
        summary4 = rep4.generate_json()["summary"]["anti_hooking"]
        assert summary4["status"] == "SKIP"
        assert summary4["skip_reason"]

    def test_status_anti_hooking_error(self):
        """Anti-hooking com error no topo => ERROR (bypass/observação falhou)."""
        rep = Reporter(device_info=DEVICE, package_name="pkg")
        rep.collect("anti_hooking", {
            "protection_detected": True, "bypass_successful": None,
            "error": "bypass: spawn falhou",
        })
        assert rep.generate_json()["summary"]["anti_hooking"]["status"] == "ERROR"

    def test_blocked_bypass_is_a_resisted_protection(self):
        """App que bloqueou a auditoria: a proteção resistiu (OK + motivo)."""
        rep = Reporter(device_info=DEVICE, package_name="pkg")
        rep.collect("anti_hooking", {
            "protection_detected": True, "bypass_successful": False,
            "bypass_details": {"blocked": True},
        })
        summary = rep.generate_json()["summary"]["anti_hooking"]
        assert summary["status"] == "OK"
        assert summary["blocked_reason"]

    def test_blocked_ssl_bypass_is_a_resisted_pinning(self):
        """App que bloqueou a auditoria: o pinning resistiu (OK + motivo)."""
        rep = Reporter(device_info=DEVICE, package_name="pkg")
        rep.collect("ssl_pinning", {
            "pinning_detected": True, "pinning_type": "okhttp",
            "bypass_successful": False,
            "bypass_details": {"blocked": True},
        })
        summary = rep.generate_json()["summary"]["ssl_pinning"]
        assert summary["status"] == "OK"
        assert summary["blocked_reason"]


class TestGenerateHtml:
    """Renderização do template HTML."""

    def test_html_contains_brand_and_status(self):
        """HTML contém a marca RASPilot e os badges de status."""
        html = _reporter().generate_html()
        assert "RASPilot" in html
        assert "Piloto Automático de Auditoria RASP" in html
        assert "FALHOU" in html
        assert "Detecção" in html
        assert "Bypass" in html
        assert "com.example.app" in html

    def test_html_escapes_package(self):
        """Package name hostil é escapado no HTML."""
        rep = Reporter(device_info=DEVICE, package_name="<script>alert(1)</script>")
        html = rep.generate_html()
        assert "<script>alert(1)</script>" not in html

    def test_html_includes_json_blob(self):
        """O JSON completo está embutido (escapado) para consumo por LLMs."""
        html = _reporter().generate_html()
        assert "tool_name" in html
        assert "anti_root" in html
        assert "bypass_successful" in html

    def test_html_includes_execution_log(self):
        """O HTML traz a seção de execução com a mesma trilha do JSON."""
        html = _reporter().generate_html()
        assert "Registro de execução" in html
        assert "Tentar neutralizar as checagens anti-hook do app" in html
        assert "evidências:" in html


class TestSave:
    """Persistência dos relatórios."""

    def test_save_writes_both_files(self, tmp_path):
        """Salva .json e .html com nome <pkg>_<timestamp>."""
        rep = Reporter(
            device_info=DEVICE, package_name="com.example.app",
            output_dir=str(tmp_path),
        )
        for name, result in RESULTS.items():
            rep.collect(name, result)
        json_path, html_path = rep.save()

        assert os.path.isfile(json_path)
        assert os.path.isfile(html_path)
        assert json_path.endswith(".json") and html_path.endswith(".html")
        assert "com.example.app_" in json_path

        with open(json_path, encoding="utf-8") as fh:
            doc = json.load(fh)
        assert doc["summary"]["anti_root"]["status"] == "FALHOU"
        assert doc["execution_log"]
        assert doc["metadata"]["schema_version"] == SCHEMA_VERSION

    def test_slug_sanitizes_package(self):
        """Pacotes exóticos viram slug seguro (pontos preservados)."""
        assert Reporter._slug("com.foo/bar baz") == "com.foo_bar_baz"
        assert Reporter._slug("///") == "app"


def test_anti_frida_inconclusive_is_error():
    """Resultado inconclusivo (vulnerable=None) vira ERROR, não OK."""
    rep = Reporter(device_info=DEVICE, package_name="pkg")
    rep.collect("anti_frida", {
        "vulnerable": None,
        "frida_present": True,
        "app_detection": {"observation_status": "crashed"},
    })
    summary = rep.generate_json()["summary"]["anti_frida"]
    assert summary["status"] == "ERROR"
    assert summary["error"]


def test_static_profile_is_embedded():
    """O perfil estático completo entra no JSON quando disponível."""
    profile = {"available": True, "apk": {"sha256": "abc"}}
    rep = Reporter(
        device_info=DEVICE, package_name="com.example.app",
        static_profile=profile,
    )
    assert rep.generate_json()["static_profile"] == profile


def test_ssl_pinning_suspected_blocked_is_not_reported_as_absent():
    """Suspeita + probe bloqueado não pode virar "não aplicável"."""
    rep = Reporter(device_info=DEVICE, package_name="com.example.app")
    rep.collect("ssl_pinning", {
        "pinning_detected": False,
        "pinning_suspected": True,
        "pinning_type": "none",
        "bypass_successful": None,
        "evidence": [],
        "bypass_skipped_reason": (
            "o app bloqueou a auditoria durante o probe de SSL; "
            "o pinning não foi confirmado"
        ),
        "detection": {
            "pinning_detected": False,
            "asc_weak_only": True,
            "asc_weak_evidence": ["indício fraco de pinning"],
        },
        "bypass_details": {
            "blocked": True,
            "success": False,
            "intercepted_hosts": [],
            "bypass_logs": ["probe instalado", "app encerrou"],
        },
    })
    log = rep.generate_json()["execution_log"]
    phases = {step["phase"]: step for step in log}
    assert phases["static"]["outcome"] == "suspected"
    assert phases["bypass"]["outcome"] == "blocked"
    assert "bloqueou" in phases["bypass"]["details"]
    assert "suspeita=sim" in phases["verdict"]["details"]


def test_html_na_status_uses_na_css_class():
    """O status N/A não gera a classe CSS inválida ``n/a``."""
    rep = Reporter(device_info=DEVICE, package_name="com.example.app")
    rep.collect("ssl_pinning", {
        "pinning_detected": False,
        "static_analysis": {"present": False},
    })
    html = rep.generate_html()
    assert rep.generate_json()["summary"]["ssl_pinning"]["status"] == "N/A"
    assert "badge na" in html
    assert "summary-card na" in html
    assert "badge n/a" not in html
    assert "summary-card n/a" not in html


def test_bypass_error_is_shown_before_inconclusive():
    """Quando ``success is None`` e há erro, a trilha mostra ``error``."""
    rep = Reporter(device_info=DEVICE, package_name="com.example.app")
    rep.collect("anti_emulator", {
        "protection_detected": True,
        "bypass_successful": None,
        "bypass_skipped_reason": "bypass não exercitado",
        "bypass_details": {
            "success": None,
            "inconclusive": True,
            "error": "agente não carregou",
        },
    })
    log = rep.generate_json()["execution_log"]
    bypass = [s for s in log if s["phase"] == "bypass"][0]
    assert bypass["outcome"] == "error"
    assert "agente não carregou" in bypass["details"]


def test_save_json_only(tmp_path):
    """--json-only grava somente o JSON."""
    rep = Reporter(device_info=DEVICE, package_name="com.example.app",
                   output_dir=str(tmp_path))
    rep.collect("anti_frida", {"vulnerable": False, "frida_present": True})
    json_path, html_path = rep.save(write_html=False)
    assert json_path.endswith(".json")
    assert html_path == ""
    assert list(tmp_path.glob("*.json"))
    assert not list(tmp_path.glob("*.html"))
