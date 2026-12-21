"""Testes do SSLPinningCheck — detecção estática e bypass."""

from __future__ import annotations

import os
import shutil
import subprocess
import zipfile
from unittest import mock

import pytest

from checks.ssl_pinning import SSL_BYPASS_SCRIPT, SSLPinningCheck


def _make_apk(path: str, entries: dict) -> str:
    """Cria um APK sintético (zip) com as entradas fornecidas.

    Args:
        path: Caminho do arquivo a criar.
        entries: ``{nome: bytes}``.

    Returns:
        O mesmo ``path`` recebido.
    """
    with zipfile.ZipFile(path, "w") as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return path


def _pinning_finding(
    value: str, evidence: str = "", confidence: str = "medium"
) -> dict:
    """Achado estático mínimo do vetor pinning."""
    return {
        "vector": "pinning",
        "source": "apk_bytes",
        "kind": "signature",
        "value": value,
        "evidence": evidence or f"[APK] {value}",
        "confidence": confidence,
        "label": value,
    }


def _static_pinning_profile(
    findings: list,
    confidence: str = "medium",
    app_evidence: bool = False,
    gaps: list | None = None,
) -> dict:
    """Perfil estático mínimo para exercitar a interpretação do check."""
    return {
        "available": True,
        "engine": "asc",
        "version": "test",
        "package": "com.example.app",
        "vectors": {
            "pinning": {
                "present": bool(findings),
                "confidence": confidence if findings else "none",
                "findings": findings if findings else [],
                "total": len(findings),
                "sources": ["apk_bytes"],
                "techniques": [item.get("value", "") for item in findings],
                "app_evidence": app_evidence,
            }
        },
        "coverage": {
            "pinning": {
                "bypass_hooks": [],
                "possible_gaps": gaps or [],
                "static_present": bool(findings),
                "app_evidence": app_evidence,
            }
        },
        "manifest": {"available": True, "package": "com.example.app"},
        "rasp_sdks": [],
        "classes_count": 1,
        "limitations": [],
        "errors": [],
    }


class TestDetectPinning:
    """Detecção estática de pinning no APK."""

    def test_okhttp_detected(self, tmp_path):
        """CertificatePinner no dex => type=okhttp."""
        apk = _make_apk(str(tmp_path / "ok.apk"), {
            "classes.dex": b"dex\n035\x00okhttp3/CertificatePinner\x00",
        })
        res = SSLPinningCheck(mock.MagicMock()).detect_pinning("pkg", apk_path=apk)
        assert res["pinning_detected"] is True
        assert res["type"] == "okhttp"

    def test_network_security_config_detected(self, tmp_path):
        """networkSecurityConfig no Manifest binário => type=nsc."""
        apk = _make_apk(str(tmp_path / "nsc.apk"), {
            "AndroidManifest.xml": (
                b"\x03\x00" + "networkSecurityConfig".encode("utf-16le")
            ),
        })
        res = SSLPinningCheck(mock.MagicMock()).detect_pinning("pkg", apk_path=apk)
        assert res["pinning_detected"] is True
        assert res["type"] == "network_security_config"

    def test_flutter_detected(self, tmp_path):
        """libflutter.so => type=flutter."""
        apk = _make_apk(str(tmp_path / "fl.apk"), {
            "lib/arm64-v8a/libflutter.so": b"\x7fELFFLUTTER",
            "assets/flutter_assets/AssetManifest.bin": b"x",
        })
        res = SSLPinningCheck(mock.MagicMock()).detect_pinning("pkg", apk_path=apk)
        assert res["pinning_detected"] is True
        assert res["type"] == "flutter"

    def test_trustkit_detected(self, tmp_path):
        """TrustKit => type=trustkit."""
        apk = _make_apk(str(tmp_path / "tk.apk"), {
            "classes.dex": b"com.datatheorem.android.trustkit\x00",
        })
        res = SSLPinningCheck(mock.MagicMock()).detect_pinning("pkg", apk_path=apk)
        assert res["type"] == "trustkit"

    def test_native_conscrypt_detected(self, tmp_path):
        """Conscrypt nativo => type=native."""
        apk = _make_apk(str(tmp_path / "nc.apk"), {
            "classes.dex": b"org.conscrypt.Platform\x00",
        })
        res = SSLPinningCheck(mock.MagicMock()).detect_pinning("pkg", apk_path=apk)
        assert res["type"] == "native"

    def test_no_pinning(self, tmp_path):
        """APK limpo => pinning_detected=False, type=none."""
        apk = _make_apk(str(tmp_path / "clean.apk"), {
            "classes.dex": b"dex\n035\x00com.example.plain\x00",
        })
        res = SSLPinningCheck(mock.MagicMock()).detect_pinning("pkg", apk_path=apk)
        assert res["pinning_detected"] is False
        assert res["type"] == "none"

    def test_priority_okhttp_over_nsc(self, tmp_path):
        """Com okhttp + nsc, o principal é okhttp."""
        apk = _make_apk(str(tmp_path / "both.apk"), {
            "classes.dex": b"okhttp3/CertificatePinner\x00",
            "AndroidManifest.xml": "networkSecurityConfig".encode("utf-16le"),
        })
        res = SSLPinningCheck(mock.MagicMock()).detect_pinning("pkg", apk_path=apk)
        assert res["type"] == "okhttp"
        assert "network_security_config" in res["all_types"]

    def test_pull_failure_returns_error(self):
        """Sem APK e sem pm path: erro estruturado, sem exceção."""
        dm = mock.MagicMock()
        dm.run_shell.return_value = {"ok": False, "rc": 1, "stdout": "", "stderr": "err"}
        res = SSLPinningCheck(dm).detect_pinning("com.missing")
        assert res["pinning_detected"] is False
        assert "error" in res


class TestAttemptBypass:
    """Bypass dinâmico com sessão Frida falsa."""

    class _FakeScript:
        def __init__(self, messages):
            self._messages = messages
            self._cb = None

        def on(self, event, cb):
            self._cb = cb

        def load(self):
            for m in self._messages:
                self._cb(m, None)

        def unload(self):
            pass

    class _FakeSession:
        def __init__(self, messages):
            self._messages = messages

        def create_script(self, source, **kwargs):
            # O script real (com prelúdio da bridge) deve ser lido do disco.
            # O kill_trace.js recebe mensagens próprias (lista vazia aqui).
            if "ssl" in source.lower():
                return TestAttemptBypass._FakeScript(self._messages)
            return TestAttemptBypass._FakeScript([])

        def detach(self):
            pass

    def test_success_with_host_evidence(self):
        """Bypass com caminho pin-específico e host => success=True."""
        dm = mock.MagicMock()
        dm.spawn_app.return_value = self._FakeSession([
            {"type": "send", "payload": {"type": "ssl-bypass",
                                          "message": "OkHttp CertificatePinner.check bypass (api.x.com)"}},
            {"type": "send", "payload": {"type": "ssl-bypass-pin",
                                          "host": "api.x.com",
                                          "kind": "okhttp-certificate-pinner"}},
        ])
        dm.last_spawn_pid = 42
        dm.is_app_alive.return_value = True
        with mock.patch("checks.ssl_pinning.OBSERVATION_POLL_INTERVAL", 0.0):
            res = SSLPinningCheck(dm).attempt_bypass("com.app")
        assert res["success"] is True
        assert res["intercepted_hosts"] == ["api.x.com"]
        assert res["pin_bypassed"] == ["api.x.com"]
        assert res["tls_host_seen"] == ["api.x.com"]
        assert res["evidence_strength"] == "pin"

    def test_failure_without_evidence(self):
        """Apenas logs de instalação (sem bypass real) => success=False."""
        dm = mock.MagicMock()
        dm.spawn_app.return_value = self._FakeSession([
            {"type": "send", "payload": {"type": "ssl-bypass",
                                          "message": "OkHttp CertificatePinner.check(String, List) hookado"}},
        ])
        with mock.patch("checks.ssl_pinning.OBSERVATION_POLL_INTERVAL", 0.0):
            res = SSLPinningCheck(dm).attempt_bypass("com.app")
        assert res["success"] is False

    def test_spawn_error_is_captured(self):
        """Erro no spawn vira dict com error, sem exceção."""
        dm = mock.MagicMock()
        dm.spawn_app.side_effect = RuntimeError("spawn falhou")
        res = SSLPinningCheck(dm).attempt_bypass("com.app")
        assert res["success"] is False
        assert "spawn falhou" in res["error"]

    def test_app_kill_reported_not_evidence(self):
        """Mensagens do kill_trace entram como diagnóstico, não evidência."""
        dm = mock.MagicMock()
        dm.spawn_app.return_value = self._FakeSession([
            {"type": "send", "payload": {"type": "app-kill",
                                          "message": "System.exit(1) <- com.x.Security.kill"}},
        ])
        with mock.patch("checks.ssl_pinning.OBSERVATION_POLL_INTERVAL", 0.0):
            res = SSLPinningCheck(dm).attempt_bypass("com.app")
        assert any(log.startswith("app-kill:") for log in res["bypass_logs"])
        assert res["success"] is False

    def test_app_death_captured(self):
        """Morte durante o bypass registra a causa externa no resultado."""
        dm = mock.MagicMock()
        dm.spawn_app.return_value = self._FakeSession([])
        dm.last_spawn_pid = 42
        dm.is_app_alive.return_value = False
        dm.capture_death_cause.return_value = {
            "evidence": [], "signal": None,
            "summary": "sem registro externo (SIGKILL externo ou exit_group direto)",
        }
        with mock.patch("checks.ssl_pinning.OBSERVATION_POLL_INTERVAL", 0.0):
            res = SSLPinningCheck(dm).attempt_bypass("com.app", window=3)
        assert res["app_alive_at_end"] is False
        assert res["death_cause"]["signal"] is None
        assert any(log.startswith("death_cause:") for log in res["bypass_logs"])
        assert res["success"] is False

    def test_kill_trace_script_exists(self):
        """O kill_trace.js existe e cobre os vetores de morte essenciais."""
        from checks.ssl_pinning import KILL_TRACE_SCRIPT

        assert os.path.isfile(KILL_TRACE_SCRIPT)
        with open(KILL_TRACE_SCRIPT, encoding="utf-8") as fh:
            source = fh.read()
        for marker in (
            "System.exit", "Runtime.exit", "Runtime.halt", "killProcess",
            "tgkill", "killpg", "abort", "syscall", "app-kill", "backtrace",
            "raspilotFindExport",
        ):
            assert marker in source, f"vetor ausente: {marker}"
        # A camada Java e instalada por um dos helpers de compatibilidade.
        assert ("raspilotPerformJava" in source
                or "raspilotDeferJava" in source)

    def test_script_file_exists(self):
        """O arquivo ssl_bypass.js existe e cobre as camadas essenciais."""
        assert os.path.isfile(SSL_BYPASS_SCRIPT)
        with open(SSL_BYPASS_SCRIPT, encoding="utf-8") as fh:
            source = fh.read()
        for marker in (
            "CertificatePinner", "HostnameVerifier", "TrustManager",
            "NetworkSecurityTrustManager", "Conscrypt", "WebViewClient",
            "SSL_CTX_set_custom_verify", "libflutter.so",
        ):
            assert marker in source, f"camada ausente: {marker}"

    def test_install_logs_never_match_evidence_markers(self):
        """Nenhum log de instalação ('hookado') contém marcador de evidência."""
        from checks.ssl_pinning import EVIDENCE_MARKERS

        with open(SSL_BYPASS_SCRIPT, encoding="utf-8") as fh:
            lines = fh.read().splitlines()
        for line in lines:
            if "log(" in line and "hookado" in line:
                for marker in EVIDENCE_MARKERS:
                    assert marker not in line, f"instalação vira evidência: {line}"

    def test_load_message_is_not_evidence(self):
        """O log de carga do script nunca casa com marcador de evidência.

        Regressão: o marcador 'bypass' (sem parêntese) casava com o nome
        do próprio arquivo ('ssl_bypass.js carregado') e contaminava o
        veredito.
        """
        from checks.ssl_pinning import EVIDENCE_MARKERS

        assert not any(m in "ssl_bypass.js carregado" for m in EVIDENCE_MARKERS)

    def test_okhttp_retry_sni_and_classloader(self):
        """O bypass tem retry/classloaders para OkHttp e SNI no caminho nativo."""
        with open(SSL_BYPASS_SCRIPT, encoding="utf-8") as fh:
            source = fh.read()
        assert "enumerateClassLoaders" in source
        assert "ClassFactory" in source
        assert "scheduleOkHttpRetries" in source
        assert "SSL_get_servername" in source

    def test_anti_frida_script_exists(self):
        """O anti_frida_bypass.js existe e cobre os hooks essenciais."""
        path = SSL_BYPASS_SCRIPT.replace("ssl_bypass.js", "anti_frida_bypass.js")
        assert os.path.isfile(path)
        with open(path, encoding="utf-8") as fh:
            source = fh.read()
        for marker in ("strstr", "strcmp", "memcmp", "File.exists", "Runtime.exec",
                       "ProcessBuilder", "pthread_setname_np"):
            assert marker in source, f"hook ausente: {marker}"

    def test_anti_root_script_exists(self):
        """O anti_root_bypass.js existe e cobre os hooks essenciais."""
        path = SSL_BYPASS_SCRIPT.replace("ssl_bypass.js", "anti_root_bypass.js")
        assert os.path.isfile(path)
        with open(path, encoding="utf-8") as fh:
            source = fh.read()
        for marker in ("RootBeer", "File.exists", "Runtime.exec", "SystemProperties"):
            assert marker in source, f"hook ausente: {marker}"


class TestRunAll:
    """Combinação detecção + bypass."""

    def test_no_pinning_skips_bypass(self, tmp_path):
        """Sem pinning: bypass_successful=None (não aplicável)."""
        apk = _make_apk(str(tmp_path / "clean.apk"), {"classes.dex": b"plain"})
        dm = mock.MagicMock()
        res = SSLPinningCheck(dm).run_all("com.clean", apk_path=apk)
        assert res["pinning_detected"] is False
        assert res["bypass_successful"] is None
        dm.spawn_app.assert_not_called()

    def test_pinning_with_successful_bypass(self, tmp_path):
        """Pinning detectado + evidência de bypass => bypass_successful=True."""
        apk = _make_apk(str(tmp_path / "ok.apk"), {
            "classes.dex": b"okhttp3/CertificatePinner\x00",
        })
        dm = mock.MagicMock()
        dm.spawn_app.return_value = TestAttemptBypass._FakeSession([
            {"type": "send", "payload": {"type": "ssl-bypass",
                                          "message": "CertificatePinner.check bypass (api.x.com)"}},
            {"type": "send", "payload": {"type": "ssl-bypass-pin",
                                          "host": "api.x.com",
                                          "kind": "okhttp-certificate-pinner"}},
        ])
        dm.last_spawn_pid = 42
        dm.is_app_alive.return_value = True
        with mock.patch("checks.ssl_pinning.OBSERVATION_POLL_INTERVAL", 0.0):
            res = SSLPinningCheck(dm).run_all("com.app", apk_path=apk)
        assert res["pinning_detected"] is True
        assert res["pinning_type"] == "okhttp"
        assert res["bypass_successful"] is True
        assert res["timestamp"]


    def test_bypass_blocked_by_app_is_a_resisted_pinning(self, tmp_path):
        """App que bloqueia o bypass prova que o pinning resistiu."""
        apk = _make_apk(str(tmp_path / "ok.apk"), {
            "classes.dex": b"okhttp3/CertificatePinner\x00",
        })
        dm = mock.MagicMock()
        dm.spawn_app.return_value = TestAttemptBypass._FakeSession([])
        dm.last_spawn_pid = 42
        dm.is_app_alive.return_value = False
        dm.capture_death_cause.return_value = {
            "evidence": [], "signal": "SIGKILL", "summary": "SIGKILL",
        }
        dm.logcat_since.return_value = [
            "10-16 10:00:00.000 42 42 E com.app: "
            "CertificatePinner: pinning failed (certificate pinning violation)",
            "10-16 10:00:00.000 42 42 I ActivityManager: "
            "Process com.app (pid 42) has died",
        ]
        dm.baseline = {"available": True, "alive_at_end": True}
        with mock.patch("checks.ssl_pinning.OBSERVATION_POLL_INTERVAL", 0.0):
            res = SSLPinningCheck(dm).run_all("com.app", apk_path=apk)
        assert res["pinning_detected"] is True
        assert res["bypass_successful"] is False
        assert res["bypass_details"]["blocked"] is True

    def test_death_by_other_vector_is_not_credited_to_pinning(
        self, tmp_path
    ):
        """Morte com log de root/tamper não vira 'pinning resistiu'."""
        apk = _make_apk(str(tmp_path / "ok.apk"), {
            "classes.dex": b"okhttp3/CertificatePinner\x00",
        })
        dm = mock.MagicMock()
        dm.spawn_app.return_value = TestAttemptBypass._FakeSession([])
        dm.last_spawn_pid = 42
        dm.is_app_alive.return_value = False
        dm.capture_death_cause.return_value = {
            "evidence": [], "signal": "SIGKILL", "summary": "SIGKILL",
        }
        dm.logcat_since.return_value = [
            "10-16 10:00:00.000 42 42 E com.app: root detected, tamper detected",
            "10-16 10:00:00.000 42 42 I ActivityManager: "
            "Process com.app (pid 42) has died",
        ]
        dm.baseline = {"available": True, "alive_at_end": True}
        with mock.patch("checks.ssl_pinning.OBSERVATION_POLL_INTERVAL", 0.0):
            res = SSLPinningCheck(dm).run_all("com.app", apk_path=apk)
        assert res["bypass_details"]["blocked"] is False
        assert res["bypass_successful"] is None


class TestReliability:
    """Propagação de erro e rigor da evidência de bypass."""

    def test_detection_error_is_propagated(self):
        """Falha ao obter o APK vira ERROR, não N/A."""
        dm = mock.MagicMock()
        dm.run_shell.return_value = {
            "ok": False, "rc": 1, "stdout": "", "stderr": "pull falhou"
        }
        res = SSLPinningCheck(dm).run_all("com.missing")
        assert res["bypass_successful"] is None
        assert "error" in res
        dm.spawn_app.assert_not_called()

    def test_config_only_logs_are_not_success(self):
        """Log de configuração nativa sem host não comprova bypass."""
        dm = mock.MagicMock()
        dm.spawn_app.return_value = TestAttemptBypass._FakeSession([
            {"type": "send", "payload": {
                "type": "ssl-bypass",
                "message": "libssl.so: SSL_get_verify_result -> X509_V_OK",
            }},
        ])
        dm.last_spawn_pid = 42
        dm.is_app_alive.return_value = True
        with mock.patch("checks.ssl_pinning.OBSERVATION_POLL_INTERVAL", 0.0):
            res = SSLPinningCheck(dm).attempt_bypass("com.app", window=2)
        assert res["success"] is False
        assert res["evidence_strength"] == "config_only"
        assert res["effective_logs"]

    def test_bypass_never_exercised_is_inconclusive(self):
        """Bypass instalado e nunca exercitado não é "resistiu ao bypass".

        Sem uma requisição TLS observada, o pinning não chegou a ser
        testado: a conclusão honesta é inconclusivo.
        """
        dm = mock.MagicMock()
        dm.spawn_app.return_value = TestAttemptBypass._FakeSession([
            {"type": "send", "payload": {
                "type": "ssl-bypass",
                "message": "libssl.so: SSL_get_verify_result -> X509_V_OK",
            }},
        ])
        dm.last_spawn_pid = 42
        dm.is_app_alive.return_value = True
        with mock.patch("checks.ssl_pinning.OBSERVATION_POLL_INTERVAL", 0.0), \
             mock.patch.object(
                 SSLPinningCheck, "detect_pinning",
                 return_value={
                     "pinning_detected": True, "type": "okhttp",
                     "evidence": ["[okhttp] classe okhttp3.CertificatePinner"],
                 },
             ):
            res = SSLPinningCheck(dm).run_all("com.app", window=2)
        assert res["bypass_successful"] is None
        assert "não exercido" in res["bypass_skipped_reason"]

    def test_bypass_without_any_signal_is_inconclusive(self):
        """Sem host e sem log de configuração, nada foi exercitado.

        Não há como afirmar que o pinning resistiu ao bypass: o bypass
        pode simplesmente não ter interceptado nenhuma conexão.
        """
        dm = mock.MagicMock()
        dm.spawn_app.return_value = TestAttemptBypass._FakeSession([])
        dm.last_spawn_pid = 42
        dm.is_app_alive.return_value = True
        with mock.patch("checks.ssl_pinning.OBSERVATION_POLL_INTERVAL", 0.0), \
             mock.patch.object(
                 SSLPinningCheck, "detect_pinning",
                 return_value={
                     "pinning_detected": True, "type": "okhttp",
                     "evidence": ["[okhttp] classe okhttp3.CertificatePinner"],
                 },
             ):
            res = SSLPinningCheck(dm).run_all("com.app", window=2)
        assert res["bypass_successful"] is None
        assert res["bypass_details"]["evidence_strength"] == "none"
        assert "não exercido" in res["bypass_skipped_reason"]

    def test_success_requires_alive_app_and_host(self):
        """Host pin-específico com app morto não é sucesso."""
        dm = mock.MagicMock()
        dm.spawn_app.return_value = TestAttemptBypass._FakeSession([
            {"type": "send", "payload": {"type": "ssl-bypass-pin",
                                          "host": "api.x.com",
                                          "kind": "okhttp-certificate-pinner"}},
        ])
        dm.last_spawn_pid = 42
        dm.is_app_alive.return_value = False
        dm.capture_death_cause.return_value = {
            "evidence": [], "signal": "SIGKILL", "summary": "SIGKILL",
        }
        with mock.patch("checks.ssl_pinning.OBSERVATION_POLL_INTERVAL", 0.0):
            res = SSLPinningCheck(dm).attempt_bypass("com.app", window=2)
        assert res["success"] is False
        assert res["intercepted_hosts"] == ["api.x.com"]
        assert res["pin_bypassed"] == ["api.x.com"]

    def test_logcat_evidence_is_attached(self):
        """O logcat do intervalo é anexado ao resultado do bypass."""
        dm = mock.MagicMock()
        dm.spawn_app.return_value = TestAttemptBypass._FakeSession([
            {"type": "send", "payload": {"type": "ssl-bypass-pin",
                                          "host": "api.x.com",
                                          "kind": "okhttp-certificate-pinner"}},
        ])
        dm.last_spawn_pid = 42
        dm.is_app_alive.return_value = True
        dm.logcat_since.return_value = [
            "10-16 10:00:00.000 42 42 E com.app: SSLHandshakeException: pinning",
        ]
        with mock.patch("checks.ssl_pinning.OBSERVATION_POLL_INTERVAL", 0.0):
            res = SSLPinningCheck(dm).attempt_bypass("com.app", window=2)
        assert res["success"] is True
        assert res["logcat"]["tls_errors"]
        assert res["logcat_evidence"]


class TestEvidenceSplit:
    """Tráfego TLS genérico não é vitória de pinning."""

    def test_non_pinning_https_is_not_a_pin_bypass(self):
        """App HTTPS normal: TLS observado, mas nenhum pin contornado."""
        dm = mock.MagicMock()
        dm.spawn_app.return_value = TestAttemptBypass._FakeSession([
            {"type": "send", "payload": {
                "type": "ssl-bypass",
                "message": "TrustManagerImpl.checkServerTrusted bypass (api.example)",
            }},
            {"type": "send", "payload": {
                "type": "ssl-bypass",
                "message": "OkHttp OkHostnameVerifier.verify bypass (api.example)",
            }},
            {"type": "send", "payload": {
                "type": "ssl-bypass",
                "message": "libssl.so: SSL_get_verify_result -> X509_V_OK (api.example)",
            }},
            {"type": "send", "payload": {
                "type": "ssl-bypass-host", "host": "api.example",
            }},
        ])
        dm.last_spawn_pid = 42
        dm.is_app_alive.return_value = True
        with mock.patch("checks.ssl_pinning.OBSERVATION_POLL_INTERVAL", 0.0):
            res = SSLPinningCheck(dm).attempt_bypass("com.example.app", window=2)
        assert res["tls_observed"] is True
        assert res["tls_host_seen"] == ["api.example"]
        assert res["pin_bypassed"] == []
        assert res["success"] is False
        assert res["evidence_strength"] != "host"

    @pytest.mark.parametrize("kind", [
        "okhttp-certificate-pinner",
        "trustkit",
        "nsc-pin-set",
        "native-custom-verify",
        "webview-ssl-error",
        "flutter",
    ])
    def test_pin_specific_hook_counts_as_bypass(self, kind):
        """Cada caminho pin-específico pode sustentar success=True."""
        dm = mock.MagicMock()
        dm.spawn_app.return_value = TestAttemptBypass._FakeSession([
            {"type": "send", "payload": {
                "type": "ssl-bypass-pin",
                "host": "api.example",
                "kind": kind,
            }},
        ])
        dm.last_spawn_pid = 42
        dm.is_app_alive.return_value = True
        with mock.patch("checks.ssl_pinning.OBSERVATION_POLL_INTERVAL", 0.0):
            res = SSLPinningCheck(dm).attempt_bypass("com.example.app", window=2)
        assert res["pin_bypassed"] == ["api.example"]
        assert res["success"] is True
        assert res["evidence_strength"] == "pin"

    def test_tls_error_without_pin_evidence_prevents_success(self):
        """Erro de TLS no logcat sem caminho pin-específico não é sucesso."""
        dm = mock.MagicMock()
        dm.spawn_app.return_value = TestAttemptBypass._FakeSession([
            {"type": "send", "payload": {
                "type": "ssl-bypass",
                "message": "TrustManagerImpl.checkServerTrusted bypass (api.example)",
            }},
            {"type": "send", "payload": {
                "type": "ssl-bypass-host", "host": "api.example",
            }},
        ])
        dm.last_spawn_pid = 42
        dm.is_app_alive.return_value = True
        dm.logcat_since.return_value = [
            "10-16 10:00:00.000 42 42 E com.example.app: "
            "SSLHandshakeException: pinning failed",
        ]
        with mock.patch("checks.ssl_pinning.OBSERVATION_POLL_INTERVAL", 0.0):
            res = SSLPinningCheck(dm).attempt_bypass("com.example.app", window=2)
        assert res["success"] is False
        assert res["logcat"]["tls_errors"]
        assert "TLS" in res["error"] or "pinning" in res["error"].lower()

    def test_run_all_generic_tls_is_inconclusive(self, tmp_path):
        """Pinning estático + só TLS genérico => inconclusivo, não vitória."""
        apk = _make_apk(str(tmp_path / "ok.apk"), {
            "classes.dex": b"okhttp3/CertificatePinner\x00",
        })
        dm = mock.MagicMock()
        dm.spawn_app.return_value = TestAttemptBypass._FakeSession([
            {"type": "send", "payload": {
                "type": "ssl-bypass-host", "host": "api.example",
            }},
        ])
        dm.last_spawn_pid = 42
        dm.is_app_alive.return_value = True
        with mock.patch("checks.ssl_pinning.OBSERVATION_POLL_INTERVAL", 0.0):
            res = SSLPinningCheck(dm).run_all("com.example.app", apk_path=apk)
        assert res["tls_observed"] is True
        assert res["bypass_successful"] is None
        assert res["bypass_details"]["success"] is False
        assert res["bypass_details"]["evidence_strength"] != "host"

    def test_webview_and_late_module_hooks_extract_hosts(self):
        """WebView/Flutter usam URL/SNI e módulos tardios são cobertos."""
        with open(SSL_BYPASS_SCRIPT, encoding="utf-8") as fh:
            source = fh.read()
        for marker in (
            "webViewHost", "getUrl()", "SSL_get_servername",
            "ssl-bypass-pin", "ClassLoader.loadClass",
            "android_dlopen_ext", "System.loadLibrary",
            "cronet", "quic", "sslModuleNames",
        ):
            assert marker in source, f"cobertura ausente: {marker}"


class TestStaticWeakEvidence:
    """Tecnologia presente não é o mesmo que pinning configurado."""

    def test_flutter_only_is_suspected(self):
        profile = _static_pinning_profile(
            [_pinning_finding(
                "libflutter.so",
                "[APK] flutter: biblioteca libflutter.so empacotada",
                confidence="low",
            )],
            confidence="low",
        )
        res = SSLPinningCheck(mock.MagicMock(), mode="detect").run_all(
            "com.example.app", static_profile=profile
        )
        assert res["pinning_detected"] is False
        assert res["pinning_suspected"] is True
        assert res["status_hint"] == "SKIP"
        assert res["bypass_skipped_reason"]

    def test_nsc_without_pin_set_is_suspected(self):
        profile = _static_pinning_profile([
            _pinning_finding(
                "networkSecurityConfig",
                "[APK] networkSecurityConfig no Manifest",
            ),
            _pinning_finding(
                "NetworkSecurityTrustManager",
                "[APK] NetworkSecurityTrustManager",
            ),
        ])
        res = SSLPinningCheck(mock.MagicMock(), mode="detect").run_all(
            "com.example.app", static_profile=profile
        )
        assert res["pinning_detected"] is False
        assert res["pinning_suspected"] is True
        assert res["status_hint"] == "SKIP"

    def test_network_security_trust_manager_only_is_suspected(self):
        profile = _static_pinning_profile([
            _pinning_finding(
                "NetworkSecurityTrustManager",
                "[APK] NetworkSecurityTrustManager",
            ),
        ])
        res = SSLPinningCheck(mock.MagicMock(), mode="detect").run_all(
            "com.example.app", static_profile=profile
        )
        assert res["pinning_detected"] is False
        assert res["pinning_suspected"] is True
        assert res["status_hint"] == "SKIP"

    def test_pin_set_remains_detected(self):
        profile = _static_pinning_profile([
            _pinning_finding(
                "<pin-set>",
                "[APK] elemento <pin-set> em network security config",
                confidence="high",
            ),
        ], confidence="high")
        res = SSLPinningCheck(mock.MagicMock(), mode="detect").run_all(
            "com.example.app", static_profile=profile
        )
        assert res["pinning_detected"] is True
        assert not res.get("pinning_suspected")


class TestEnvironmentAndLiveness:
    """Morte por instrumentação não é veredito de pinning."""

    def test_anti_instrumentation_death_is_environment_inconclusive(
        self, tmp_path
    ):
        apk = _make_apk(str(tmp_path / "ok.apk"), {
            "classes.dex": b"okhttp3/CertificatePinner\x00",
        })
        dm = mock.MagicMock()
        dm.spawn_app.return_value = TestAttemptBypass._FakeSession([])
        dm.last_spawn_pid = 42
        dm.is_app_alive.return_value = False
        dm.capture_death_cause.return_value = {
            "evidence": [], "signal": "SIGSEGV", "summary": "SIGSEGV",
        }
        dm.logcat_since.return_value = [
            "10-16 10:00:00.000 42 42 E com.example.app: "
            "frida-agent crash SIGSEGV",
            "10-16 10:00:00.000 42 42 I ActivityManager: "
            "Process com.example.app (pid 42) has died",
        ]
        dm.baseline = {"available": True, "alive_at_end": True}
        with mock.patch("checks.ssl_pinning.OBSERVATION_POLL_INTERVAL", 0.0):
            res = SSLPinningCheck(dm).run_all(
                "com.example.app", apk_path=apk
            )
        assert res["bypass_successful"] is None
        assert res["bypass_details"]["blocked"] is False
        assert res["bypass_details"]["environment_blocked"] is True
        assert "ambiente" in res["bypass_skipped_reason"].lower() or \
            "instrument" in res["bypass_skipped_reason"].lower()

    def test_unknown_liveness_is_not_success(self):
        dm = mock.MagicMock()
        dm.spawn_app.return_value = TestAttemptBypass._FakeSession([
            {"type": "send", "payload": {
                "type": "ssl-bypass-pin",
                "host": "api.example",
                "kind": "okhttp-certificate-pinner",
            }},
        ])
        dm.last_spawn_pid = 42
        dm.is_app_alive.return_value = None
        with mock.patch("checks.ssl_pinning.OBSERVATION_POLL_INTERVAL", 0.0):
            res = SSLPinningCheck(dm).attempt_bypass(
                "com.example.app", window=2
            )
        assert res["app_alive_at_end"] is None
        assert res["success"] is False
        assert "liveness" in res["error"].lower()


class TestLateCoverageAndAppSignals:
    """Cobertura tardia de classes/módulos e sinal de atividade do app."""

    def test_script_covers_late_webview_classloader_and_modules(self):
        """WebView concreta, DexClassLoader e módulos nativos tardios."""
        with open(SSL_BYPASS_SCRIPT, encoding="utf-8") as fh:
            source = fh.read()
        for marker in (
            "setWebViewClient",
            "onPageFinished",
            "ClassLoader",
            "DexClassLoader",
            "BaseDexClassLoader",
            "findClass",
            "SSL_set_tlsext_host_name",
            "libcronet.so",
            "libquic.so",
            "libmonochrome.so",
            "android_dlopen_ext",
            "System.loadLibrary",
            "ssl-app-signal",
            "markAppSignal",
        ):
            assert marker in source, f"cobertura tardia ausente: {marker}"
        # A descoberta de módulos não pode parar nos três primeiros nomes.
        assert "slice(0, 3)" not in source
        assert "slice(0,3)" not in source

    def test_app_signal_is_recorded_but_never_pin_evidence(self):
        """Página WebView concluída corrobora o fluxo, não o unpinning."""
        dm = mock.MagicMock()
        dm.spawn_app.return_value = TestAttemptBypass._FakeSession([
            {"type": "send", "payload": {
                "type": "ssl-app-signal",
                "host": "https://api.example/checkout",
                "kind": "webview-onPageFinished",
            }},
        ])
        dm.last_spawn_pid = 42
        dm.is_app_alive.return_value = True
        with mock.patch("checks.ssl_pinning.OBSERVATION_POLL_INTERVAL", 0.0):
            res = SSLPinningCheck(dm).attempt_bypass(
                "com.example.app", window=2
            )
        assert res["app_signals"] == [
            "webview-onPageFinished: https://api.example/checkout"
        ]
        assert res["app_signal_observed"] is True
        assert res["pin_bypassed"] == []
        assert res["success"] is False
        assert res["coverage_gaps"]

    def test_app_signal_does_not_replace_pin_evidence(self):
        """Sinal de app + caminho pin-específico mantém a separação."""
        dm = mock.MagicMock()
        dm.spawn_app.return_value = TestAttemptBypass._FakeSession([
            {"type": "send", "payload": {
                "type": "ssl-bypass-pin",
                "host": "api.example",
                "kind": "okhttp-certificate-pinner",
            }},
            {"type": "send", "payload": {
                "type": "ssl-app-signal",
                "host": "api.example",
                "kind": "webview-onPageFinished",
            }},
        ])
        dm.last_spawn_pid = 42
        dm.is_app_alive.return_value = True
        with mock.patch("checks.ssl_pinning.OBSERVATION_POLL_INTERVAL", 0.0):
            res = SSLPinningCheck(dm).attempt_bypass(
                "com.example.app", window=2
            )
        assert res["success"] is True
        assert res["pin_bypassed"] == ["api.example"]
        assert res["app_signals"]
        assert res["evidence_strength"] == "pin"

    def test_host_extraction_from_sni_cache(self, tmp_path):
        """normalizeHost/hostFromSsl extraem host de URL e SNI cacheado."""
        node = shutil.which("node")
        if not node:
            pytest.skip("node indisponível para executar o helper JS")
        with open(SSL_BYPASS_SCRIPT, encoding="utf-8") as fh:
            source = fh.read()
        probe = (
            "var send = function () {};\n"
            "var Java = { available: false };\n"
            + source.replace("\nmain();", "\n")
            + """
var urlHost = normalizeHost('https://user@api.example:8443/path');
if (urlHost !== 'api.example') { throw new Error('url host: ' + urlHost); }
var fakeSsl = {
    isNull: function () { return false; },
    toString: function () { return '0x1234'; }
};
rememberSni(fakeSsl, 'https://sni.example:443/x');
var sniHost = hostFromSsl('libmissing.so', fakeSsl);
if (sniHost !== 'sni.example') { throw new Error('sni host: ' + sniHost); }
console.log('ok');
"""
        )
        probe_path = tmp_path / "ssl_host_probe.js"
        probe_path.write_text(probe, encoding="utf-8")
        result = subprocess.run(
            [node, str(probe_path)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert result.returncode == 0, result.stderr
        assert "ok" in result.stdout

    def test_coverage_gaps_are_explicit_in_run_all(self, tmp_path):
        """O resultado carrega as lacunas parciais de Flutter/Cronet/QUIC."""
        apk = _make_apk(str(tmp_path / "ok.apk"), {
            "classes.dex": b"okhttp3/CertificatePinner\x00",
        })
        dm = mock.MagicMock()
        dm.spawn_app.return_value = TestAttemptBypass._FakeSession([
            {"type": "send", "payload": {
                "type": "ssl-bypass-pin",
                "host": "api.example",
                "kind": "okhttp-certificate-pinner",
            }},
        ])
        dm.last_spawn_pid = 42
        dm.is_app_alive.return_value = True
        with mock.patch("checks.ssl_pinning.OBSERVATION_POLL_INTERVAL", 0.0):
            res = SSLPinningCheck(dm).run_all(
                "com.example.app", apk_path=apk
            )
        gaps = " ".join(res["coverage_gaps"]).lower()
        assert "flutter" in gaps
        assert "cronet" in gaps
        assert "quic" in gaps
