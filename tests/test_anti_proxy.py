"""Testes do check de proxy/VPN (estático, dinâmico e bypass)."""

from __future__ import annotations

import os
import zipfile

from checks.anti_proxy import MODULE_COVERAGE, PROXY_SCRIPT, AntiProxyCheck
from reporter import Reporter


def _make_apk(path, blobs: dict) -> str:
    with zipfile.ZipFile(path, "w") as archive:
        for name, data in blobs.items():
            archive.writestr(name, data)
    return str(path)


class FakeXposed:
    """Gerenciador de módulo fake com evidência pré-definida."""

    def __init__(self, evidence, lines=None, alive=True):
        self.evidence = evidence
        self.lines = list(lines or [])
        self.alive = alive
        self.calls = []

    def detect(self):
        return {"available": True, "name": "fake"}

    def run_phase(self, config, window=12, interact=False):
        self.calls.append(config)
        return {
            "ok": True,
            "run": {
                "pid": 123,
                "app_alive_at_end": self.alive,
                "evidence": self.evidence,
                "lines": self.lines,
                "module_ready": True,
            },
            "error": None,
        }


def test_static_detects_proxy_and_vpn_signatures(tmp_path):
    apk = _make_apk(tmp_path / "app.apk", {
        "classes.dex": b"...http.proxyHost...android.net.VpnService...",
        "AndroidManifest.xml": b"manifest",
    })
    result = AntiProxyCheck(object()).detect_static(
        "com.example.app", apk_path=apk
    )
    assert result["static_detected"] is True
    assert result["confidence"] == "high"
    assert "proxy_strings" in result["types"]
    assert any("http.proxyHost" in item for item in result["evidence"])


def test_static_clean_apk_is_not_detected(tmp_path):
    apk = _make_apk(tmp_path / "clean.apk", {
        "classes.dex": b"hello world",
        "AndroidManifest.xml": b"manifest",
    })
    result = AntiProxyCheck(object()).detect_static(
        "com.example.app", apk_path=apk
    )
    assert result["static_detected"] is False
    assert result["confidence"] == "none"


def test_module_probe_parses_proxy_queries():
    evidence = [
        {
            "kind": "observe", "channel": "proxy:proxy",
            "method": "ProxySelector.select", "detail": "https://example.test",
        },
        {
            "kind": "spoof", "channel": "proxy:proxy",
            "method": "System.getProperty", "detail": "http.proxyHost=127.0.0.1",
        },
    ]
    check = AntiProxyCheck(
        object(), method="module", xposed=FakeXposed(evidence)
    )
    result = check.attempt_module_probe("com.example.app", window=1)
    # Consulta pura é indício, não proteção confirmada.
    assert result["indicated"] is True
    assert result["detected"] is False
    assert result["strong_signals"]
    assert result["channels"]["proxy"]
    # A consulta forte conta como indício, mas não é uma reação do app.
    assert result["reaction_observed"] is False
    assert result["query_only"] is True
    assert "sem reação" in result["details"]


def test_module_probe_marks_observed_threat_as_reaction():
    evidence = [
        {
            "kind": "observe", "channel": "proxy:vpn",
            "method": "NetworkCapabilities.hasTransport", "detail": "TRANSPORT_VPN",
        },
    ]
    lines = [
        "10-29 13:00:00.000 123 456 I com.example.app: vpn detected: blocking access"
    ]
    check = AntiProxyCheck(
        object(), method="module", xposed=FakeXposed(evidence, lines=lines)
    )
    result = check.attempt_module_probe("com.example.app", window=1)
    assert result["detected"] is True
    assert result["reaction_observed"] is True
    assert result["query_only"] is False
    assert result["details"].startswith("app reagiu")


def test_module_bypass_reports_success_with_masked_channel():
    evidence = [
        {
            "kind": "observe", "channel": "proxy:vpn",
            "method": "NetworkCapabilities.hasTransport", "detail": "TRANSPORT_VPN",
        },
        {
            "kind": "mask", "channel": "proxy:vpn",
            "method": "NetworkCapabilities.hasTransport", "detail": "TRANSPORT_VPN=false",
        },
    ]
    check = AntiProxyCheck(
        object(), method="module", xposed=FakeXposed(evidence)
    )
    result = check.attempt_module_bypass("com.example.app", window=1)
    assert result["success"] is True
    assert result["masked_channels"]
    assert result["evidence_strength"] == "masked"
    assert result["tls_neutralized"] == 0


def test_module_bypass_records_tls_layer():
    evidence = [
        {
            "kind": "neutralize", "channel": "tls",
            "method": "SSLContext.init", "detail": "trust manager permissivo",
        },
        {
            "kind": "neutralize", "channel": "tls",
            "method": "Conscrypt.Platform.checkServerTrusted",
            "detail": "validação ignorada",
        },
    ]
    check = AntiProxyCheck(
        object(), method="module", xposed=FakeXposed(evidence)
    )
    result = check.attempt_module_bypass("com.example.app", window=1)
    assert result["tls_neutralized"] == 2
    assert "SSLContext.init" in result["tls_methods"]
    assert "Conscrypt.Platform.checkServerTrusted" in result["tls_methods"]


def test_module_bypass_records_network_event_filter():
    evidence = [
        {
            "kind": "neutralize", "channel": "tls",
            "method": "event", "detail": "NetworkProxyConfigured",
        },
        {
            "kind": "observe", "channel": "tls", "method": "event",
            "detail": "action=SslCertificateValidationFailed reason=1779",
        },
    ]
    check = AntiProxyCheck(
        object(), method="module", xposed=FakeXposed(evidence)
    )
    result = check.attempt_module_bypass("com.example.app", window=1)
    assert result["events_suppressed"] == 1
    assert any(
        "SslCertificateValidationFailed" in item
        for item in result["tls_events"]
    )


def test_module_bypass_query_only_is_not_masked():
    """Consulta observada (sem evento mask real) não conta como máscara."""
    evidence = [
        {
            "kind": "observe", "channel": "proxy:vpn",
            "method": "NetworkCapabilities.hasTransport", "detail": "TRANSPORT_VPN",
        },
    ]
    check = AntiProxyCheck(
        object(), method="module", xposed=FakeXposed(evidence)
    )
    result = check.attempt_module_bypass("com.example.app", window=1)
    assert result["masked_channels"] == []
    assert result["success"] is not True


def test_module_probe_unclassified_death_is_not_protection():
    """Morte sem classificação no probe não é proteção confirmada."""
    evidence = [
        {
            "kind": "observe", "channel": "proxy:proxy",
            "method": "ProxySelector.select", "detail": "https://example.test",
        },
    ]
    check = AntiProxyCheck(
        object(), method="module",
        xposed=FakeXposed(evidence, alive=False),
    )
    result = check.attempt_module_probe("com.example.app", window=1)
    assert result["detected"] is False
    assert result["reaction_observed"] is False
    assert result["observation_status"] == "inconclusive"


def test_module_bypass_unclassified_death_is_inconclusive():
    """Morte sem classificação no bypass não é resistência da proteção."""
    evidence = [
        {
            "kind": "mask", "channel": "proxy:vpn",
            "method": "NetworkCapabilities.hasTransport", "detail": "TRANSPORT_VPN=false",
        },
    ]
    check = AntiProxyCheck(
        object(), method="module",
        xposed=FakeXposed(evidence, alive=False),
    )
    result = check.attempt_module_bypass("com.example.app", window=1)
    assert result["success"] is None
    assert result["inconclusive"] is True
    assert result["blocked"] is False


def test_module_bypass_rasp_death_is_blocked():
    """Morte atribuível ao RASP é resistência real ao bypass."""
    evidence = [
        {
            "kind": "mask", "channel": "proxy:vpn",
            "method": "NetworkCapabilities.hasTransport", "detail": "TRANSPORT_VPN=false",
        },
    ]
    lines = [
        "10-29 13:00:00.000 123 456 I com.example.app: vpn detected: blocking access",
    ]
    check = AntiProxyCheck(
        object(), method="module",
        xposed=FakeXposed(evidence, lines=lines, alive=False),
    )
    result = check.attempt_module_bypass("com.example.app", window=1)
    assert result["blocked"] is True
    assert result["success"] is False


def test_module_bypass_frida_death_is_not_proxy_protection():
    """Morte por Frida/TLS pertence a outro vetor, não a proxy/VPN."""
    evidence = [
        {
            "kind": "mask", "channel": "proxy:vpn",
            "method": "NetworkCapabilities.hasTransport", "detail": "TRANSPORT_VPN=false",
        },
    ]
    lines = [
        "10-29 13:00:00.000 123 456 I com.example.app: frida-server detected",
    ]
    check = AntiProxyCheck(
        object(), method="module",
        xposed=FakeXposed(evidence, lines=lines, alive=False),
    )
    result = check.attempt_module_bypass("com.example.app", window=1)
    assert result["blocked"] is False
    assert result["success"] is None
    assert result["inconclusive"] is True


def test_module_probe_tls_line_is_not_proxy_reaction():
    """Erro de TLS não é reação de proxy/VPN."""
    evidence = [
        {
            "kind": "observe", "channel": "proxy:proxy",
            "method": "ProxySelector.select", "detail": "https://example.test",
        },
    ]
    lines = [
        "10-29 13:00:00.000 123 456 E com.example.app: "
        "SSLHandshakeException: pinning failed",
    ]
    check = AntiProxyCheck(
        object(), method="module", xposed=FakeXposed(evidence, lines=lines)
    )
    result = check.attempt_module_probe("com.example.app", window=1)
    assert result["detected"] is False
    assert result["reaction_observed"] is False
    assert result["query_only"] is True


def test_query_only_is_skip_not_failure():
    """Consulta sem reação vira SKIP, não FALHOU."""
    detection = {
        "detected": False,
        "indicated": True,
        "query_only": True,
        "detection_methods_found": ["ProxySelector.select: consulta"],
        "strong_signals": ["ProxySelector.select: consulta"],
        "weak_signals": [],
        "channels": {"proxy": ["ProxySelector.select: consulta"]},
        "app_alive_at_end": True,
        "observed": True,
        "observation_status": "ok",
    }
    check = AntiProxyCheck(object(), mode="detect")
    result = check.run_all(
        "com.example.app",
        precomputed_detection=detection,
        static_profile=_clean_profile(),
    )
    assert result["protection_detected"] is False
    assert result["query_only"] is True
    assert result["status_hint"] == "SKIP"


def test_query_only_does_not_run_bypass():
    """Consulta sem reação não habilita a fase de bypass."""
    from unittest import mock

    detection = {
        "detected": False,
        "indicated": True,
        "query_only": True,
        "detection_methods_found": ["ProxySelector.select: consulta"],
        "strong_signals": [],
        "weak_signals": [],
        "channels": {"proxy": ["ProxySelector.select: consulta"]},
        "app_alive_at_end": True,
        "observed": True,
        "observation_status": "ok",
    }
    check = AntiProxyCheck(object(), mode="bypass")
    with mock.patch.object(check, "attempt_bypass") as bypass:
        result = check.run_all(
            "com.example.app",
            precomputed_detection=detection,
            static_profile=_clean_profile(),
        )
    bypass.assert_not_called()
    assert result["status_hint"] == "SKIP"
    assert result["bypass_successful"] is None


def _clean_profile():
    return {
        "available": True,
        "engine": "builtin",
        "vectors": {
            "proxy": {
                "present": False,
                "confidence": "none",
                "findings": [],
                "total": 0,
                "sources": [],
                "owners": {},
                "techniques": [],
                "app_evidence": False,
            }
        },
        "coverage": {
            "proxy": {
                "bypass_hooks": [],
                "possible_gaps": [],
                "static_present": False,
            }
        },
    }


def test_run_all_detect_mode_skips_bypass():
    detection = {
        "detected": True,
        "detection_methods_found": ["ProxySelector.select: consulta"],
        "strong_signals": ["ProxySelector.select: consulta"],
        "weak_signals": [],
        "channels": {"proxy": ["ProxySelector.select: consulta"]},
        "app_alive_at_end": True,
        "observed": True,
        "observation_status": "ok",
    }
    check = AntiProxyCheck(object(), mode="detect")
    result = check.run_all(
        "com.example.app",
        precomputed_detection=detection,
        static_profile=_clean_profile(),
    )
    assert result["protection_detected"] is True
    assert result["bypass_successful"] is None
    assert result["status_hint"] == "SKIP"
    assert "detect" in result["bypass_skipped_reason"]


def test_run_all_bypass_success_is_falhou():
    detection = {
        "detected": True,
        "detection_methods_found": ["ProxySelector.select: consulta"],
        "strong_signals": ["ProxySelector.select: consulta"],
        "weak_signals": [],
        "channels": {"proxy": ["ProxySelector.select: consulta"]},
        "app_alive_at_end": True,
        "observed": True,
        "observation_status": "ok",
    }
    bypass = {
        "success": True,
        "blocked": False,
        "app_alive_at_end": True,
        "masked_channels": ["ProxySelector.select: NO_PROXY"],
        "exposed_channels": [],
        "evidence_strength": "masked",
    }
    check = AntiProxyCheck(object(), mode="bypass")
    result = check.run_all(
        "com.example.app",
        precomputed_detection=detection,
        precomputed_bypass=bypass,
        static_profile=_clean_profile(),
    )
    assert result["bypass_successful"] is True
    assert result["status_hint"] == "FALHOU"
    assert result["proxy_detected"] is True


def test_reporter_anti_proxy_verdicts_and_log():
    result = {
        "protection_detected": True,
        "proxy_detected": True,
        "vpn_detected": False,
        "bypass_successful": True,
        "bypass_method": "module",
        "probe_method": "module",
        "protection_sources": ["static_apk", "dynamic", "module"],
        "static_detection": {
            "static_detected": True,
            "confidence": "high",
            "evidence": ["[proxy_strings] http.proxyHost"],
        },
        "static_analysis": {
            "engine": "asc", "owners": {"app": 1},
            "app_evidence": True, "coverage": {"possible_gaps": []},
        },
        "app_detection": {
            "detected": True,
            "detection_methods_found": ["ProxySelector.select: consulta"],
            "strong_signals": ["ProxySelector.select: consulta"],
            "weak_signals": [],
            "channels": {"proxy": ["ProxySelector.select: consulta"]},
            "app_alive_at_end": True,
            "observed": True,
            "observation_status": "ok",
        },
        "bypass_details": {
            "success": True,
            "masked_channels": ["ProxySelector.select: NO_PROXY"],
            "exposed_channels": [],
            "evidence_strength": "masked",
        },
        "evidence_strength": "masked",
        "status_hint": "FALHOU",
        "verdict_reason": "proteção de proxy contornada",
    }
    reporter = Reporter(
        device_info={}, package_name="com.example.app",
    )
    reporter.collect("anti_proxy", result)
    doc = reporter.generate_json()
    summary = doc["summary"]["anti_proxy"]
    assert summary["status"] == "FALHOU"
    assert summary["proxy_detected"] is True
    assert summary["detection"]["status"] == "detected"
    assert summary["bypass"]["status"] == "bypassed"
    phases = {
        step["phase"]: step
        for step in doc["execution_log"]
        if step["check"] == "anti_proxy"
    }
    assert phases["static"]["outcome"] == "detected"
    assert phases["detection"]["outcome"] == "detected"
    assert phases["bypass"]["outcome"] == "success"


class TestScriptReplacements:
    """A porta stealth do frida-server chega ao proc_filter.js."""

    def test_frida_port_is_rendered_decimal_and_hex(self):
        from unittest import mock

        from checks.stealth import PROC_FILTER_SCRIPT
        from script_loader import render_script

        dm = mock.MagicMock()
        dm.frida_port = 12345
        dm.last_spawn_package = "com.example.app"
        check = AntiProxyCheck(dm)
        with open(PROC_FILTER_SCRIPT, encoding="utf-8") as fh:
            source = fh.read()
        rendered = render_script(source, check._script_replacements("probe"))
        assert "12345" in rendered
        assert "3039" in rendered
        assert "__RASPILOT_FRIDA_PORT" not in rendered


class TestDeathClassification:
    """Morte genérica não é reação de proxy/VPN."""

    def test_generic_crash_without_proxy_evidence_is_unclassified(self):
        from unittest import mock

        check = AntiProxyCheck(mock.MagicMock())
        logcat = {
            "available": True,
            "categories": {},
            "high_categories": {},
            "target_lines": [],
            "vendor_signals": [],
            "death": {
                "detected": True,
                "kind": "crash",
                "signal": "SIGABRT",
            },
            "security_signals": [],
        }
        res = check._classify_death(
            logcat, {"available": True, "alive_at_end": True}, False
        )
        assert res == "unclassified_death"
        assert check._death_vector(logcat, res) is None


class TestNativeAndEnvCoverage:
    """Detecção nativa e por variáveis de ambiente, além das APIs Java."""

    def test_script_covers_getenv_getifaddrs_and_route(self):
        assert os.path.isfile(PROXY_SCRIPT)
        with open(PROXY_SCRIPT, encoding="utf-8") as fh:
            source = fh.read()
        for marker in (
            "System.getenv",
            "http_proxy",
            "https_proxy",
            "all_proxy",
            "getifaddrs",
            "/proc/net/route",
            "isVpnInterface",
            "tun",
            "ppp",
        ):
            assert marker in source, f"cobertura nativa ausente: {marker}"

    def test_module_coverage_lists_native_detection(self):
        covered = " ".join(MODULE_COVERAGE["covered"]).lower()
        gaps = " ".join(MODULE_COVERAGE["not_covered"]).lower()
        assert "getifaddrs" in covered
        assert "/proc/net/route" in covered
        assert "getenv" in covered
        # A leitura da rota deixou de ser lacuna; netlink continua sendo.
        assert "leitura nativa de /proc/net/route" not in gaps
        assert "getifaddrs/if_nameindex" not in gaps
        assert "netlink" in gaps

    def test_native_query_only_is_indication_not_protection(self):
        """getifaddrs/rota observados sem reação não confirmam proteção."""
        detection = {
            "detected": False,
            "indicated": True,
            "query_only": True,
            "detection_methods_found": ["getifaddrs: tun0"],
            "strong_signals": ["getifaddrs: tun0"],
            "weak_signals": [],
            "channels": {"vpn": ["getifaddrs: tun0"]},
            "app_alive_at_end": True,
            "observed": True,
            "observation_status": "ok",
        }
        check = AntiProxyCheck(object(), mode="detect")
        result = check.run_all(
            "com.example.app",
            precomputed_detection=detection,
            static_profile=_clean_profile(),
        )
        assert result["protection_detected"] is False
        assert result["query_only"] is True
        assert result["status_hint"] == "SKIP"

    def test_death_vector_is_specific(self):
        check = AntiProxyCheck(object())
        proxy_log = {
            "available": True,
            "high_categories": {"proxy": 1},
            "categories": {"proxy": 1},
            "target_lines": [],
            "vendor_signals": [],
            "death": {"detected": True, "kind": "crash"},
        }
        assert check._classify_death(
            proxy_log, {"available": True, "alive_at_end": True}, False
        ) == "rasp_reaction"
        assert check._death_vector(proxy_log, "rasp_reaction") == "proxy"

        vpn_log = {
            "available": True,
            "high_categories": {"vpn": 1},
            "categories": {"vpn": 1},
            "target_lines": [],
            "vendor_signals": [],
            "death": {"detected": True, "kind": "crash"},
        }
        assert check._death_vector(vpn_log, "rasp_reaction") == "vpn"

        generic = {
            "available": True,
            "high_categories": {},
            "categories": {},
            "target_lines": [],
            "vendor_signals": [],
            "death": {"detected": True, "kind": "crash"},
        }
        assert check._classify_death(
            generic, {"available": True, "alive_at_end": True}, False
        ) == "unclassified_death"
        assert check._death_vector(generic, "unclassified_death") is None
