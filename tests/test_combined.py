"""Testes da observação/bypass combinados em sessão única."""

from __future__ import annotations

from unittest import mock

from checks.combined import (
    POST_WINDOW_RECHECK_SECONDS,
    PRE_RESUME_JAVA_TIMEOUT,
    _frida_detection,
    _hooking_detection,
    _static_verdict_classes,
    _verdict_replacements,
    run_combined_bypass,
    run_combined_observation,
)
from checks.anti_frida import DETECTION_SCRIPT as FRIDA_DETECTION_SCRIPT
from checks.anti_hooking import HOOK_DETECTION_SCRIPT
from verdict_hook import VERDICT_HOOK_SCRIPT


class _Script:
    def __init__(self, messages):
        self.messages = messages
        self._cb = None
        self.unloaded = False

    def on(self, event, cb):
        self._cb = cb

    def load(self):
        for msg in self.messages:
            self._cb(msg, None)

    def unload(self):
        self.unloaded = True


class _Session:
    def __init__(self, messages=None):
        self.messages = messages or []
        self.sources = []
        self.detached = False

    def create_script(self, source, **kwargs):
        self.sources.append(source)
        messages = list(self.messages)
        if "var Java = bridge;" in source:
            # A camada Java e instalada de forma adiada: o script
            # sinaliza a prontidao depois do carregamento.
            messages.append({"type": "send", "payload": {
                "type": "raspilot-java-ready", "label": "fake"}})
        return _Script(messages)

    def detach(self):
        self.detached = True


# Marcadores estáveis de cada camada carregada. Verificar *o que* foi
# carregado é mais robusto do que contar scripts: a composição das
# camadas muda conforme o modo, mas o comportamento exigido não.
def _has(source, marker):
    return marker in source


def _count(session, marker):
    return sum(1 for src in session.sources if _has(src, marker))


def _java_sources(session):
    """Fontes carregadas com a bridge Java."""
    return [src for src in session.sources if _has(src, "var Java = bridge;")]


def test_combined_observation_runs_one_session():
    """Observação combinada carrega as camadas nativa e Java uma única vez."""
    dm = mock.MagicMock()
    dm.is_app_alive.return_value = True
    dm.logcat_since.return_value = []
    dm.baseline = None
    session = _Session()
    resumed = []
    with mock.patch("checks.combined.OBSERVATION_POLL_INTERVAL", 0.0):
        frida, hooking = run_combined_observation(
            dm, session, 42, "com.example.app", 1, 0,
            on_resume=lambda: resumed.append(True),
        )
    assert resumed == [True]
    # camada Java carregada uma única vez, com a bridge
    assert _count(session, "var Java = bridge;") == 1
    # a fase nativa carrega o mesmo script de detecção, sem a bridge
    assert _count(session, "frida-detection") == 2
    assert frida["vulnerable"] is True
    assert hooking["detected"] is False


def test_combined_observation_no_java():
    """--no-java não carrega a bridge Java."""
    dm = mock.MagicMock()
    dm.is_app_alive.return_value = True
    dm.logcat_since.return_value = []
    dm.baseline = None
    session = _Session()
    with mock.patch("checks.combined.OBSERVATION_POLL_INTERVAL", 0.0):
        frida, hooking = run_combined_observation(
            dm, session, 42, "com.example.app", 1, 0,
            on_resume=lambda: None, no_java=True,
        )
    assert _count(session, "var Java = bridge;") == 0
    assert frida["java_skipped"] is True
    assert hooking["java_skipped"] is True


def test_combined_observation_mode_detect_does_not_neutralize():
    """No modo detect a evasão fica desligada: a reação do app precisa
    acontecer para ser observada."""
    dm = mock.MagicMock()
    dm.is_app_alive.return_value = True
    dm.logcat_since.return_value = []
    dm.baseline = None
    session = _Session()
    with mock.patch("checks.combined.OBSERVATION_POLL_INTERVAL", 0.0):
        run_combined_observation(
            dm, session, 42, "com.example.app", 1, 0,
            on_resume=lambda: None, mode="detect",
        )
    assert _count(session, "auto-destruição neutralizada") == 0


def test_combined_observation_never_loads_the_evasion():
    """Observar a detecção exige que a reação do app possa acontecer.

    Com a evasão anti-Frida ativa, o app não enxerga os artefatos de
    instrumentação e a observação não observa nada — o check mediria a
    stealth da ferramenta, e não a proteção do app. A evasão pertence à
    etapa de bypass.
    """
    for mode in ("detect", "bypass", "stealth"):
        dm = mock.MagicMock()
        dm.is_app_alive.return_value = True
        dm.logcat_since.return_value = []
        dm.baseline = None
        session = _Session()
        with mock.patch("checks.combined.OBSERVATION_POLL_INTERVAL", 0.0):
            run_combined_observation(
                dm, session, 42, "com.example.app", 1, 0,
                on_resume=lambda: None, mode=mode,
            )
        assert _count(session, "auto-destruição neutralizada") == 0, mode


def test_combined_bypass_reuses_one_spawn():
    """Anti-hooking e SSL compartilham o mesmo spawn de bypass."""
    messages = [
        {"type": "send", "payload": {
            "type": "raspilot-hooking-bypass",
            "message": "neutralizado: Class.forName -> null",
        }},
        {"type": "send", "payload": {
            "type": "ssl-bypass-pin", "host": "api.example",
            "kind": "okhttp-certificate-pinner",
        }},
        {"type": "send", "payload": {
            "type": "ssl-bypass",
            "message": "CertificatePinner.check bypass (api.example)",
        }},
    ]
    dm = mock.MagicMock()
    dm.spawn_app.return_value = _Session(messages)
    dm.last_spawn_pid = 42
    dm.is_app_alive.return_value = True
    dm.logcat_since.return_value = []
    dm.baseline = None
    with mock.patch("checks.combined.OBSERVATION_POLL_INTERVAL", 0.0):
        hooking, ssl = run_combined_bypass(
            dm, "com.example.app", 1, mode="bypass"
        )
    dm.spawn_app.assert_called_once()
    assert hooking["success"] is True
    assert ssl["success"] is True
    assert ssl["intercepted_hosts"] == ["api.example"]
    assert ssl["pin_bypassed"] == ["api.example"]
    assert ssl["evidence_strength"] == "pin"


def test_combined_bypass_generic_host_is_not_pin_evidence():
    """ssl-bypass-host genérico não sustenta 'pinning contornado'."""
    messages = [
        {"type": "send", "payload": {
            "type": "ssl-bypass-host", "host": "api.example",
        }},
        {"type": "send", "payload": {
            "type": "ssl-bypass",
            "message": "TrustManager checkServerTrusted bypass (api.example)",
        }},
    ]
    dm = mock.MagicMock()
    dm.spawn_app.return_value = _Session(messages)
    dm.last_spawn_pid = 42
    dm.is_app_alive.return_value = True
    dm.logcat_since.return_value = []
    dm.baseline = None
    with mock.patch("checks.combined.OBSERVATION_POLL_INTERVAL", 0.0):
        _hooking, ssl = run_combined_bypass(
            dm, "com.example.app", 1, mode="bypass"
        )
    assert ssl["success"] is not True
    assert ssl["evidence_strength"] == "tls_only"
    assert ssl["pin_bypassed"] == []


def test_combined_bypass_loads_java_layers_in_one_script():
    """Os scripts Java do bypass são carregados em um único script, o que
    compila a bridge uma vez só."""
    dm = mock.MagicMock()
    dm.spawn_app.return_value = _Session()
    dm.last_spawn_pid = 42
    dm.is_app_alive.return_value = True
    dm.logcat_since.return_value = []
    dm.baseline = None
    with mock.patch("checks.combined.OBSERVATION_POLL_INTERVAL", 0.0):
        run_combined_bypass(dm, "com.example.app", 1, mode="bypass")
    # uma fase boot antes do resume + o bundle Java pós-resume. O bundle
    # do bypass é compilado uma única vez (não um script por camada).
    java_sources = _java_sources(dm.spawn_app.return_value)
    bundles = [src for src in java_sources if "CertificatePinner" in src]
    assert len(bundles) == 1
    # e as três camadas Java presentes no mesmo script
    assert "CertificatePinner" in bundles[0]
    assert "kill-trace" in bundles[0]
    assert any("instalou hooks Java boot" in src for src in java_sources)


def test_combined_bypass_includes_the_verdict_hook_in_the_bundle():
    """O hook de veredito compartilha o bundle: bridge compilada uma vez."""
    dm = mock.MagicMock()
    dm.spawn_app.return_value = _Session()
    dm.last_spawn_pid = 42
    dm.is_app_alive.return_value = True
    dm.logcat_since.return_value = []
    dm.baseline = None
    with mock.patch("checks.combined.OBSERVATION_POLL_INTERVAL", 0.0):
        run_combined_bypass(dm, "com.example.app", 1, mode="bypass")
    java_sources = _java_sources(dm.spawn_app.return_value)
    bundles = [src for src in java_sources if "CertificatePinner" in src]
    assert len(bundles) == 1
    assert "VERDICT_METHODS" in bundles[0]
    # o catálogo do host substitui os placeholders do script
    assert "__RASPILOT_VERDICT_METHODS__" not in bundles[0]


def test_combined_java_layers_chain_file_and_exec_hooks():
    """As duas camadas encadeiam File.exists/Runtime.exec em vez de sobrescrever."""
    for source in (FRIDA_DETECTION_SCRIPT, HOOK_DETECTION_SCRIPT):
        assert "prevExists" in source
        assert "prevExecString" in source
        assert "prevStart" in source
        # A implementação anterior é chamada, preservando a outra camada.
        assert "prevExists.call(this)" in source


def test_combined_tls_and_debug_only_are_not_detection():
    """TLS/debug não sustentam veredito de Frida nem de hooking."""
    logcat = {
        "available": True,
        "security_signals": [
            {"category": "tls", "confidence": "high", "line": "TLS failure"},
            {"category": "debug", "confidence": "high", "line": "TracerPid: 1"},
        ],
        "tls_errors": ["TLS failure"],
        "death": {"detected": False, "kind": None},
        "categories": {"tls": 1, "debug": 1},
        "high_categories": {"tls": 1, "debug": 1},
    }
    frida = _frida_detection(
        found=[], logcat=logcat, baseline=None, died_after=None,
        app_alive=True, java_load_error=None, java_skipped=False,
        stealth_used=False, window=5,
    )
    hooking = _hooking_detection(
        found=[], strong=[], weak=[], logcat=logcat, baseline=None,
        died_after=None, app_alive=True, java_load_error=None,
        java_skipped=False, stealth_used=False, window=5,
    )
    assert frida["vulnerable"] is True
    assert frida["detection_methods_found"] == []
    assert hooking["detected"] is False
    assert hooking["strong_signals"] == []


def test_combined_delayed_post_window_death_invalidates_result():
    """Morte logo após a janela é capturada na rechecagem."""
    dm = mock.MagicMock()
    dm.logcat_since.return_value = []
    dm.baseline = None
    dm.is_app_alive.side_effect = [True, False]
    session = _Session()
    with mock.patch("checks.combined.OBSERVATION_POLL_INTERVAL", 0.0), \
         mock.patch("checks.combined.POST_WINDOW_RECHECK_SECONDS", 0.0):
        frida, hooking = run_combined_observation(
            dm, session, 42, "com.example.app", 1, 0,
            on_resume=lambda: None,
        )
    assert frida["app_alive_at_end"] is False
    assert hooking["app_alive_at_end"] is False


def test_combined_observation_resumes_when_native_load_raises():
    """Falha no script nativo não deixa o spawn suspenso."""
    dm = mock.MagicMock()
    dm.is_app_alive.return_value = True
    dm.logcat_since.return_value = []
    dm.baseline = None
    session = _Session()
    resumed = []
    with mock.patch(
        "checks.combined.load_script", side_effect=RuntimeError("load falhou")
    ), mock.patch("checks.combined.OBSERVATION_POLL_INTERVAL", 0.0), \
         mock.patch("checks.combined.POST_WINDOW_RECHECK_SECONDS", 0.0):
        run_combined_observation(
            dm, session, 42, "com.example.app", 1, 0,
            on_resume=lambda: resumed.append(True),
        )
    assert resumed == [True]


def test_combined_bypass_resumes_when_native_load_raises():
    """Falha antes do resume no bypass combinado também retoma o app."""
    dm = mock.MagicMock()
    dm.spawn_app.return_value = _Session()
    dm.last_spawn_pid = 42
    dm.is_app_alive.return_value = True
    dm.logcat_since.return_value = []
    dm.baseline = None
    with mock.patch(
        "checks.combined.load_script_file",
        side_effect=RuntimeError("load falhou"),
    ), mock.patch("checks.combined.OBSERVATION_POLL_INTERVAL", 0.0), \
         mock.patch("checks.combined.POST_WINDOW_RECHECK_SECONDS", 0.0):
        run_combined_bypass(dm, "com.example.app", 1, mode="bypass")
    dm.resume_app.assert_called_once()


def test_hooking_death_without_hook_signal_is_not_attributed():
    """Morte causada por detecção de Frida não vira proteção anti-hook."""
    logcat = {
        "available": True,
        "death": {"kind": "crash", "detected": True},
        "crash_origin": "app",
        "categories": {"frida_agent_crash": 3},
        "security_signals": [
            {"category": "frida_agent_crash", "confidence": "low", "line": "agent"},
        ],
        "instrumentation_kill": False,
    }
    result = _hooking_detection(
        found=[],
        strong=[],
        weak=[],
        logcat=logcat,
        baseline={"available": True, "alive_at_end": True},
        died_after=5,
        app_alive=False,
        java_load_error=None,
        java_skipped=False,
        stealth_used=False,
        window=10,
    )
    assert result["detected"] is False
    assert result["death_classification"] == "unattributed_death"
    assert not any("frida_agent_crash" in item for item in result["detection_methods_found"])


def test_static_profile_supplies_verdict_class_candidates():
    """As classes do perfil estático substituem prefixos genéricos de vendor."""
    profile = {
        "available": True,
        "vectors": {
            "hooking": {
                "findings": [
                    {"class": "Lcom/example/app/SecurityCheck;", "owner": "app"},
                    {"class": "Lcom/example/app/ThreatReporter;", "owner": "app"},
                    {"class": "Landroidx/core/app/ActivityCompat;", "owner": "library"},
                ]
            }
        }
    }
    classes = _static_verdict_classes(profile)
    assert "com.example.app.SecurityCheck" in classes
    assert "com.example.app.ThreatReporter" in classes
    assert not any(name.startswith("androidx.") for name in classes)
    replacements = _verdict_replacements(profile)
    serialized = replacements["__RASPILOT_VENDOR_CLASSES__"]
    assert "com.example.app.SecurityCheck" in serialized


def test_combined_bypass_passes_static_classes_to_verdict_hook():
    """O bypass combinado entrega os candidatos estáticos ao verdict_hook.js."""
    dm = mock.MagicMock()
    dm.spawn_app.return_value = _Session()
    dm.last_spawn_pid = 42
    dm.is_app_alive.return_value = True
    dm.logcat_since.return_value = []
    dm.baseline = None
    profile = {
        "available": True,
        "vectors": {
            "hooking": {
                "findings": [
                    {"class": "Lcom/example/app/SecurityCheck;", "owner": "app"},
                ]
            }
        }
    }
    captured = {}

    def fake_bundle(session, paths, **kwargs):
        captured.update(kwargs)
        return object()

    with mock.patch(
        "checks.combined.load_java_bundle_files", side_effect=fake_bundle
    ), mock.patch(
        "checks.combined.wait_for_java_ready", return_value=True
    ), mock.patch("checks.combined.OBSERVATION_POLL_INTERVAL", 0.0), \
         mock.patch("checks.combined.POST_WINDOW_RECHECK_SECONDS", 0.0):
        run_combined_bypass(
            dm, "com.example.app", 1, mode="bypass",
            static_profile=profile,
        )
    classes = captured["replacements"]["__RASPILOT_VENDOR_CLASSES__"]
    assert "com.example.app.SecurityCheck" in classes


def test_combined_bypass_boot_java_runs_before_resume():
    """A fase Java boot é carregada antes do resume; o bundle vem depois."""
    dm = mock.MagicMock()
    dm.spawn_app.return_value = _Session()
    dm.last_spawn_pid = 42
    dm.is_app_alive.return_value = True
    dm.logcat_since.return_value = []
    dm.baseline = None
    order = []
    dm.resume_app.side_effect = lambda: order.append("resume")

    def fake_load_file(session, path, **kwargs):
        order.append(kwargs.get("name") or path)
        return object()

    def fake_bundle(session, paths, **kwargs):
        order.append(kwargs.get("name") or "bundle")
        return object()

    with mock.patch(
        "checks.combined.load_script_file", side_effect=fake_load_file
    ), mock.patch(
        "checks.combined.load_java_bundle_files", side_effect=fake_bundle
    ), mock.patch(
        "checks.combined.wait_for_java_ready", return_value=True
    ), mock.patch("checks.combined.OBSERVATION_POLL_INTERVAL", 0.0), \
         mock.patch("checks.combined.POST_WINDOW_RECHECK_SECONDS", 0.0):
        hooking, _ = run_combined_bypass(
            dm, "com.example.app", 1, mode="bypass"
        )
    assert "raspilot-combined-bypass-boot" in order
    assert order.index("raspilot-combined-bypass-boot") < order.index("resume")
    assert order.index("resume") < order.index("raspilot-combined-bypass-java")
    assert hooking["boot_java_loaded"] is True


def test_combined_grace_and_pre_resume_timeouts_are_bounded():
    """A graça pós-teardown e o boot Java têm limites razoáveis."""
    assert 3.0 <= POST_WINDOW_RECHECK_SECONDS <= 5.0
    assert 0.0 < PRE_RESUME_JAVA_TIMEOUT <= 5.0


def test_verdict_hook_has_late_sweep_and_loader_hook():
    """O veredito cobre classes carregadas depois da primeira varredura."""
    source = open(VERDICT_HOOK_SCRIPT, encoding="utf-8").read()
    for marker in (
        "MAX_SWEEP_ROUNDS", "scheduleLateSweeps", "hookLateClassLoading",
        "ClassLoader.loadClass", "lateClassCount", "handledClasses",
    ):
        assert marker in source, f"recurso ausente: {marker}"


def test_combined_observation_ignores_weak_frida_scan_signals():
    """Varredura genérica de fd/dl não vira detecção no caminho combinado."""
    dm = mock.MagicMock()
    dm.is_app_alive.return_value = True
    dm.logcat_since.return_value = []
    dm.baseline = None
    session = _Session(messages=[
        {"type": "send", "payload": {
            "type": "frida-detection",
            "method": "native_fd_symlink_scan",
            "detail": "/proc/self/fd/1 -> /system/framework/oat.odex",
        }},
        {"type": "send", "payload": {
            "type": "frida-detection",
            "method": "native_dl_iterate_phdr",
            "detail": "dl_iterate_phdr sem maps",
        }},
        {"type": "send", "payload": {
            "type": "frida-detection",
            "method": "native_memcmp",
            "detail": "needle=frida",
        }},
    ])
    with mock.patch("checks.combined.OBSERVATION_POLL_INTERVAL", 0.0):
        frida, _ = run_combined_observation(
            dm, session, 42, "com.example.app", 1, 0,
            on_resume=lambda: None,
        )
    found = " ".join(frida["detection_methods_found"])
    assert "native_memcmp" in found
    assert "native_fd_symlink_scan" not in found
    assert "native_dl_iterate_phdr:" not in found
