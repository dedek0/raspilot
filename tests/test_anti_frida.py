"""Testes do AntiFridaCheck — presença de Frida e detecção pelo app."""

from __future__ import annotations

from unittest import mock

from checks.anti_frida import (
    DETECTION_SCRIPT,
    POST_WINDOW_RECHECK_SECONDS,
    PRE_RESUME_JAVA_TIMEOUT,
    AntiFridaCheck,
    _contains_token,
)
from reporter import Reporter


class FakeModule:
    """Módulo Frida fake (apenas .name)."""

    def __init__(self, name: str):
        self.name = name


class FakeScript:
    """Script Frida fake que dispara mensagens pré-definidas no load."""

    def __init__(self, messages):
        self.messages = messages
        self._cb = None

    def on(self, event, cb):
        self._cb = cb

    def load(self):
        for msg in self.messages:
            self._cb(msg, None)

    def unload(self):
        pass


class FakeSession:
    """Sessão Frida fake com módulos e mensagens configuráveis."""

    def __init__(self, modules=None, messages=None):
        self._modules = modules or []
        self._messages = messages or []

    def enumerate_modules(self):
        return self._modules

    def create_script(self, source, **kwargs):
        return FakeScript(self._messages)


class FakeScriptExports:
    """Script Frida fake que expõe ``exports.listmodules()`` (RPC)."""

    def __init__(self, names):
        self._names = names
        self.unloaded = False

    class _Exports:
        def __init__(self, names):
            self._names = names

        def listmodules(self):
            return self._names

    @property
    def exports(self):
        return FakeScriptExports._Exports(self._names)

    def load(self):
        pass

    def unload(self):
        self.unloaded = True


class FakeSessionNoEnum:
    """Sessão Frida 17 fake, sem ``enumerate_modules`` no host."""

    def __init__(self, names):
        self._names = names
        self.created = None

    def create_script(self, source, **kwargs):
        self.created = FakeScriptExports(self._names)
        return self.created


class TestDeviceVectors:
    """Vetores de dispositivo (processos, portas, threads)."""

    def test_token_match_requires_boundary(self):
        """O termo precisa estar isolado por caracteres não alfanuméricos."""
        # Artefato real: casa.
        assert _contains_token("/data/local/tmp/frida-server", "frida") is True
        assert _contains_token("/memfd:frida-agent-64.so", "frida") is True
        assert _contains_token("libfrida.so", "libfrida") is True
        # Nome do próprio app que contém o termo: não casa.
        assert _contains_token("/data/app/com.acme.fridaplayer-1/base.apk", "frida") is False
        assert _contains_token("myfridaapp", "frida") is False
        # Termo composto, com fronteira própria.
        assert _contains_token("xposedbridge", "xposed") is False
        assert _contains_token("de.robv.android.xposed.XposedBridge", "xposed") is True

    def test_frida_processes_detected(self, fake_dm_factory):
        """frida-server no ps é detectado."""
        dm = fake_dm_factory(
            {"ps -A 2>/dev/null | grep -i frida": "root 999 1 0 0 0 S frida-server"}
        )
        res = AntiFridaCheck(dm).check_frida_processes()
        assert res["detected"] is True
        assert "frida-server" in " ".join(res["evidence"])

    def test_frida_processes_absent(self, fake_dm_factory):
        """Sem frida no ps o vetor é negativo."""
        dm = fake_dm_factory({"ps -A": "u0 123 500 0 0 0 S com.example.app"})
        res = AntiFridaCheck(dm).check_frida_processes()
        assert res["detected"] is False

    def test_frida_ports_via_netstat(self, fake_dm_factory):
        """Porta 27042 via netstat é detectada."""
        dm = fake_dm_factory(
            {"netstat -tlnp": "tcp 0 0 127.0.0.1:27042 0.0.0.0:* LISTEN 999/frida"}
        )
        res = AntiFridaCheck(dm).check_frida_ports()
        assert res["detected"] is True

    def test_frida_ports_via_proc_net_tcp(self, fake_dm_factory):
        """Fallback /proc/net/tcp com porta em hex (69A2 = 27042)."""
        dm = fake_dm_factory(
            {
                "netstat -tlnp": "",
                "ss -tlnp": "",
                "/proc/net/tcp ": (
                    "  sl  local_address rem_address\n"
                    "   1: 0100007F:69A2 00000000:0000 0A\n"
                ),
            }
        )
        res = AntiFridaCheck(dm).check_frida_ports()
        assert res["detected"] is True

    def test_frida_ports_absent(self, fake_dm_factory):
        """Sem portas Frida o vetor é negativo."""
        dm = fake_dm_factory(
            {"netstat": "", "ss": "", "/proc/net/tcp": "  sl local\n   1: 0100007F:0016\n"}
        )
        res = AntiFridaCheck(dm).check_frida_ports()
        assert res["detected"] is False

    def test_frida_threads_detected(self, fake_dm_factory):
        """Thread gum-js-loop é detectada em /proc/pid/task."""
        dm = fake_dm_factory(
            {"task/*/comm": "com.example.app\ngum-js-loop\nBinder:1_1\n"}
        )
        res = AntiFridaCheck(dm).check_frida_threads(1234)
        assert res["detected"] is True
        assert "gum-js-loop" in res["evidence"]

    def test_gmain_alone_is_not_frida_evidence(self, fake_dm_factory):
        """"gmain" é o loop do GLib: qualquer app com GLib tem uma."""
        dm = fake_dm_factory(
            {"task/*/comm": "com.example.app\ngmain\nBinder:1_1\n"}
        )
        res = AntiFridaCheck(dm).check_frida_threads(1234)
        assert res["detected"] is False
        assert res["evidence"] == []
        assert "gmain" in res["details"]

    def test_gmain_corroborates_a_frida_thread(self, fake_dm_factory):
        """Com outra thread de assinatura, gmain corrobora."""
        dm = fake_dm_factory(
            {"task/*/comm": "com.example.app\ngmain\npool-frida\n"}
        )
        res = AntiFridaCheck(dm).check_frida_threads(1234)
        assert res["detected"] is True
        assert "gmain" in res["evidence"]

    def test_detection_script_watches_memcmp(self):
        """App que compara blocos procurando o nome é detectado."""
        assert "native_memcmp" in DETECTION_SCRIPT
        assert "bytesContainFrida" in DETECTION_SCRIPT

    def test_detection_script_covers_new_probes(self):
        """As sondas novas cobrem dual-read, fds, dl_iterate, netlink e dirs."""
        for marker in (
            "native_dual_read_maps",
            "pread64",
            "readlinkat",
            "map_files",
            "dl_iterate_phdr",
            "native_dl_iterate_phdr_maps_crosscheck",
            "native_rwx_anonymous_map",
            "NETLINK_SOCK_DIAG",
            "native_netlink_sock_diag",
            "getdents64",
            "/data/adb/modules",
            "/data/adb/lspd",
            "/data/local/tmp",
            "native_pread_tracerpid",
            "TracerPid",
            "Os.listdir",
        ):
            assert marker in DETECTION_SCRIPT, f"sonda ausente: {marker}"

    def test_new_probe_payloads_are_bucketed(self):
        """Sondas fortes contam; varredura genérica de fd/dl fica fora."""
        check = AntiFridaCheck(mock.MagicMock())
        strong_methods = (
            "native_dual_read_maps",
            "native_fd_symlink_artifact",
            "native_dl_iterate_phdr_maps_crosscheck",
            "native_rwx_anonymous_map",
            "native_netlink_sock_diag",
        )
        weak_methods = (
            "native_fd_symlink_scan",
            "native_dl_iterate_phdr",
            "native_pread_tracerpid",
            "native_read_tracerpid",
        )
        session = FakeSession(messages=[
            {"type": "send", "payload": {"method": method, "detail": "x"}}
            for method in strong_methods + weak_methods
        ] + [
            {"type": "send", "payload": {
                "method": "native_dir_scan",
                "detail": "/data/local/tmp"}},
        ])
        with mock.patch("checks.anti_frida.OBSERVATION_POLL_INTERVAL", 0.0):
            res = check.check_frida_detection_in_app(session, pid=1)
        assert res["vulnerable"] is False
        found = " ".join(res["detection_methods_found"])
        for method in strong_methods:
            assert method in found
        for method in weak_methods:
            assert f"{method}: x" not in res["detection_methods_found"]
        assert "native_dir_scan" not in found

    def test_frida_package_token_regression(self):
        """``com.example.frida`` não é evidência de instrumentação."""
        assert _contains_token(
            "/data/app/com.example.frida-1/base.apk", "frida",
            ignore="com.example.frida",
        ) is False
        assert _contains_token(
            "/data/local/tmp/frida-server", "frida"
        ) is True
        assert "withoutTargetPackage" in DETECTION_SCRIPT
        assert "containsToken" in DETECTION_SCRIPT

    def test_frida_libraries_detected(self):
        """libfrida-gadget.so no processo é detectada via session."""
        check = AntiFridaCheck(mock.MagicMock())
        session = FakeSession(modules=[FakeModule("libfrida-gadget.so")])
        res = check.check_frida_libraries(1, session=session)
        assert res["detected"] is True
        assert "libfrida-gadget.so" in res["evidence"]

    def test_frida_libraries_absent(self):
        """Sem libs Frida o vetor é negativo."""
        check = AntiFridaCheck(mock.MagicMock())
        session = FakeSession(modules=[FakeModule("libc.so"), FakeModule("libtarget.so")])
        res = check.check_frida_libraries(1, session=session)
        assert res["detected"] is False

    def test_frida_libraries_via_rpc_without_host_enum(self):
        """Frida 17 (sem Session.enumerate_modules) enumera via RPC no script."""
        check = AntiFridaCheck(mock.MagicMock())
        session = FakeSessionNoEnum(["libc.so", "libfrida-gadget.so"])
        res = check.check_frida_libraries(1, session=session)
        assert res["detected"] is True
        assert "libfrida-gadget.so" in res["evidence"]
        assert session.created.unloaded is True

    def test_frida_libraries_rpc_error_is_captured(self):
        """Erro de load/enumeração via RPC vira error estruturado."""
        class _BadSession:
            def create_script(self, source, **kwargs):
                raise RuntimeError("load falhou")

        check = AntiFridaCheck(mock.MagicMock())
        res = check.check_frida_libraries(1, session=_BadSession())
        assert res["detected"] is False
        assert "load falhou" in res["error"]


class TestAppDetection:
    """Observação de detecção de Frida pelo app."""

    def test_app_without_protection_is_vulnerable(self):
        """App que não chama nada relacionado a frida => vulnerable=True."""
        check = AntiFridaCheck(mock.MagicMock())
        session = FakeSession(messages=[])
        with mock.patch("checks.anti_frida.OBSERVATION_POLL_INTERVAL", 0.0):
            res = check.check_frida_detection_in_app(session, pid=1)
        assert res["vulnerable"] is True
        assert res["detection_methods_found"] == []

    def test_app_with_protection_is_not_vulnerable(self):
        """App que executa Runtime.exec('frida') => vulnerable=False + evidência."""
        check = AntiFridaCheck(mock.MagicMock())
        session = FakeSession(messages=[{
            "type": "send",
            "payload": {"method": "Runtime.exec", "detail": "ls /data/local/tmp/frida-server"},
        }])
        with mock.patch("checks.anti_frida.OBSERVATION_POLL_INTERVAL", 0.0):
            res = check.check_frida_detection_in_app(session, pid=1)
        assert res["vulnerable"] is False
        assert res["detected"] is True
        assert any("Runtime.exec" in m for m in res["detection_methods_found"])

    def test_captured_signals_count_as_protection_even_when_crashed(self):
        """Sinais capturados sustentam proteção mesmo com janela em crash.

        A observação terminou em ``crashed`` (vulnerable=None), mas o app
        executou checagens reais antes de cair: ``detection_methods_found``
        não pode ser descartado do veredito — o relatório dizia
        "Detectado" e o bypass era pulado com "sem proteção identificada".
        """
        dm = mock.MagicMock()
        check = AntiFridaCheck(dm, mode="bypass")
        app_detection = {
            "detected": False,
            "detection_methods_found": ["native_strcmp: needle=frida-server"],
            "vulnerable": None,
            "observation_status": "crashed",
            "app_alive_at_end": False,
            "baseline": {"available": True, "alive_at_end": True},
        }
        check.attempt_bypass = mock.MagicMock(
            return_value={"success": True, "method": "stealth"}
        )
        res = check.run_all(
            session=mock.MagicMock(), pid=1234, package_name="com.app",
            app_detection=app_detection, static_profile=None,
        )
        assert res["protection_detected"] is True
        check.attempt_bypass.assert_called_once()
        assert res["bypass_successful"] is True
        assert res["bypass_skipped_reason"] is None

    def test_detection_script_exists(self):
        """O script de observação contém os hooks essenciais."""
        assert "strstr" in DETECTION_SCRIPT
        assert "Runtime.exec" in DETECTION_SCRIPT
        assert "File.exists" in DETECTION_SCRIPT
        # Técnicas nativas comuns (sem string 'frida' no alvo):
        assert "native_connect" in DETECTION_SCRIPT
        assert "27042" in DETECTION_SCRIPT
        assert "openat" in DETECTION_SCRIPT
        assert "faccessat" in DETECTION_SCRIPT
        assert "'access'" in DETECTION_SCRIPT
        assert "'stat'" in DETECTION_SCRIPT
        # Compatibilidade Frida 16/17 (validada em dispositivo real):
        assert "raspilotFindExport" in DETECTION_SCRIPT
        assert "raspilotPerformJava" in DETECTION_SCRIPT
        assert "Module.findExportByName" not in DETECTION_SCRIPT
        # Atribuição de chamador nos hooks nativos: sem ela, o runtime
        # do próprio agente (strings internas como '/frida/runtime/
        # core.js') era reportado como detecção do app.
        assert "raspilotCallerIsAppCode" in DETECTION_SCRIPT

    def test_hook_install_errors_not_counted(self):
        """Erros de instalação do próprio script não viram detecção."""
        check = AntiFridaCheck(mock.MagicMock())
        session = FakeSession(messages=[{
            "type": "send",
            "payload": {"type": "frida-detection-error",
                        "message": "instalação de strstr falhou"},
        }])
        with mock.patch("checks.anti_frida.OBSERVATION_POLL_INTERVAL", 0.0):
            res = check.check_frida_detection_in_app(session, pid=1)
        assert res["vulnerable"] is True
        assert res["detection_methods_found"] == []

    def test_prelude_lifecycle_messages_not_counted(self):
        """Mensagens do prelude Java/erro de script não são detecção do app."""
        check = AntiFridaCheck(mock.MagicMock())
        session = FakeSession(messages=[
            {"type": "send", "payload": {"type": "raspilot-java-ready"}},
            {"type": "send", "payload": {"type": "raspilot-java-bootstrap"}},
            {"type": "send", "payload": {
                "type": "raspilot-java-unavailable", "message": "sem Java"}},
            {"type": "send", "payload": {
                "type": "raspilot-script-error", "message": "hook falhou"}},
        ])
        with mock.patch("checks.anti_frida.OBSERVATION_POLL_INTERVAL", 0.0):
            res = check.check_frida_detection_in_app(session, pid=1)
        assert res["vulnerable"] is True
        assert res["detection_methods_found"] == []

    def test_app_death_during_observation_without_evidence_is_inconclusive(self):
        """Morte na janela sem logcat/baseline => inconclusivo, não RASP confirmado."""
        dm = mock.MagicMock()
        dm.is_app_alive.return_value = False
        check = AntiFridaCheck(dm)
        session = FakeSession(messages=[])
        with mock.patch("checks.anti_frida.OBSERVATION_POLL_INTERVAL", 0.0):
            res = check.check_frida_detection_in_app(session, window=3, pid=99)
        assert res["vulnerable"] is None
        assert res["app_alive_at_end"] is False
        assert res["observation_status"] == "inconclusive"

    def test_app_alive_reports_app_alive_at_end(self):
        """App vivo ao fim da janela => app_alive_at_end=True."""
        dm = mock.MagicMock()
        dm.is_app_alive.return_value = True
        check = AntiFridaCheck(dm)
        session = FakeSession(messages=[])
        with mock.patch("checks.anti_frida.OBSERVATION_POLL_INTERVAL", 0.0):
            res = check.check_frida_detection_in_app(session, window=3, pid=99)
        assert res["app_alive_at_end"] is True
        assert res["vulnerable"] is True

    def test_kill_trace_prelude_is_not_a_kill(self):
        """O carregamento do kill_trace não pode virar detecção."""
        check = AntiFridaCheck(mock.MagicMock())
        session = FakeSession(messages=[
            {"type": "send", "payload": {
                "type": "raspilot-kill-trace-ready",
                "message": "kill-trace carregado",
            }},
            # Compatibilidade: um app-kill sem pilha também não conta.
            {"type": "send", "payload": {
                "type": "app-kill", "message": "kill-trace carregado",
            }},
        ])
        with mock.patch("checks.anti_frida.OBSERVATION_POLL_INTERVAL", 0.0):
            res = check.check_frida_detection_in_app(session, pid=1)
        assert res["vulnerable"] is True
        assert res["detection_methods_found"] == []

    def test_actual_app_kill_with_stack_counts(self):
        """Um kill com chamada/pilha é evidência, mesmo com app vivo."""
        check = AntiFridaCheck(mock.MagicMock())
        session = FakeSession(messages=[{
            "type": "send",
            "payload": {
                "type": "app-kill",
                "message": "System.exit(1) <- com.example.Security.kill",
            },
        }])
        with mock.patch("checks.anti_frida.OBSERVATION_POLL_INTERVAL", 0.0):
            res = check.check_frida_detection_in_app(session, pid=1)
        assert res["vulnerable"] is False
        assert any(s.startswith("app_kill") for s in res["detection_methods_found"])

    def test_agent_termination_is_inconclusive_not_rasp(self):
        """Queda do agente é falha da instrumentação, não detecção."""
        dm = mock.MagicMock()
        dm.is_app_alive.return_value = True
        check = AntiFridaCheck(dm)
        analysis = {
            "available": True,
            "agent_terminated": True,
            "has_rasp_evidence": True,
            "security_signals": [{
                "category": "frida_agent_crash",
                "confidence": "low",
                "line": "runtime.cc:769 /memfd:frida-agent-64.so",
            }],
            "death": {"detected": False, "kind": None},
            "categories": {"frida_agent_crash": 1},
        }
        with mock.patch(
            "checks.anti_frida.analyze_since", return_value=analysis
        ), mock.patch("checks.anti_frida.OBSERVATION_POLL_INTERVAL", 0.0):
            res = check.check_frida_detection_in_app(
                FakeSession(messages=[]), window=1, pid=99,
            )
        assert res["vulnerable"] is None
        assert res["observation_status"] == "inconclusive"
        assert not any(
            s.startswith("app_terminated") for s in res["detection_methods_found"]
        )

    def test_tls_and_debug_logcat_do_not_imply_frida_detection(self):
        """TLS/debug são de outros vetores; não sustentam Frida."""
        dm = mock.MagicMock()
        dm.is_app_alive.return_value = True
        dm.logcat_since.return_value = [
            "10-16 10:00:00.000 1234 1234 E com.app : SSLHandshakeException: "
            "Certificate pinning failure",
            "10-16 10:00:01.000 1234 1234 I com.app : TracerPid: 1",
        ]
        check = AntiFridaCheck(dm)
        with mock.patch("checks.anti_frida.OBSERVATION_POLL_INTERVAL", 0.0):
            res = check.check_frida_detection_in_app(
                FakeSession(messages=[]), window=1, pid=1234,
                package_name="com.app", logcat_mark=0,
            )
        assert res["vulnerable"] is True
        assert res["detection_methods_found"] == []


class TestRunAll:
    """Consolidação."""

    def test_vulnerable_when_no_app_detection(self, fake_dm_factory):
        """frida ativo + app sem detecção => vulnerable=True."""
        dm = fake_dm_factory({
            "ps -A | grep -i frida": "root 999 1 0 0 0 S frida-server",
            "netstat": "tcp 0 0 127.0.0.1:27042 0.0.0.0:* LISTEN",
            "task/*/comm": "com.example.app",
        })
        check = AntiFridaCheck(dm)
        session = FakeSession(messages=[])
        with mock.patch("checks.anti_frida.OBSERVATION_POLL_INTERVAL", 0.0):
            res = check.run_all(session, pid=1234)
        assert res["vulnerable"] is True
        assert res["frida_present"] is True
        assert res["frida_injected_by_tool"] is True
        assert res["frida_pid"] == 1234

    def test_not_vulnerable_with_app_detection(self, fake_dm_factory):
        """App detecta frida => vulnerable=False (proteção funcionou)."""
        dm = fake_dm_factory({
            "ps -A | grep -i frida": "root 999 1 0 0 0 S frida-server",
            "netstat": "tcp 0 0 127.0.0.1:27042 0.0.0.0:* LISTEN",
            "task/*/comm": "gum-js-loop",
        })
        check = AntiFridaCheck(dm)
        session = FakeSession(messages=[{
            "type": "send",
            "payload": {"method": "File.exists", "detail": "/data/local/tmp/frida-server"},
        }])
        with mock.patch("checks.anti_frida.OBSERVATION_POLL_INTERVAL", 0.0):
            res = check.run_all(session, pid=1234)
        assert res["vulnerable"] is False
        assert res["app_detection"]["detection_methods_found"]


class TestObservationReliability:
    """Correlação de erro/logcat/baseline no veredito anti-Frida."""

    def test_observation_error_is_error_not_vulnerable(self):
        """Falha ao carregar o script vira error inconclusivo, não FALHOU."""
        class _BadSession:
            def create_script(self, source, **kwargs):
                raise RuntimeError("script load falhou")

        check = AntiFridaCheck(mock.MagicMock())
        with mock.patch("checks.anti_frida.OBSERVATION_POLL_INTERVAL", 0.0):
            res = check.check_frida_detection_in_app(_BadSession())
        assert res["vulnerable"] is None
        assert res["observation_status"] == "error"
        assert "script load falhou" in res["error"]

    def test_logcat_security_signal_marks_detection(self):
        """Sinal de segurança no logcat conta como detecção mesmo sem hook."""
        dm = mock.MagicMock()
        dm.is_app_alive.return_value = True
        dm.logcat_since.return_value = [
            "10-16 10:00:00.000 1234 1234 I com.app: detected frida-server",
        ]
        check = AntiFridaCheck(dm)
        session = FakeSession(messages=[])
        with mock.patch("checks.anti_frida.OBSERVATION_POLL_INTERVAL", 0.0):
            res = check.check_frida_detection_in_app(
                session, window=2, pid=1234, package_name="com.app", logcat_mark=0
            )
        assert res["vulnerable"] is False
        assert any(s.startswith("logcat_frida") for s in res["detection_methods_found"])

    def test_crash_after_healthy_baseline_is_a_blocked_audit(self):
        """App que sobrevive sem instrumentação e morre com ela bloqueou a auditoria.

        A atribuição exige backtrace apontando código do próprio app:
        sem backtrace (crash_origin "unknown") a morte não pode ser
        creditada ao app — é inconclusiva, não "bloqueou".
        """
        dm = mock.MagicMock()
        dm.is_app_alive.return_value = False
        dm.capture_death_cause.return_value = {
            "evidence": [], "signal": "SIGSEGV", "summary": "sinal fatal SIGSEGV",
        }
        dm.logcat_since.return_value = [
            "10-16 10:00:00.000 999 999 F DEBUG   : pid: 1234, tid: 1235, "
            "name: worker  >>> com.app <<<",
            "10-16 10:00:00.000 999 999 F DEBUG   :       #00 pc 0000000000012345  "
            "/data/app/~~abc==/com.app-xyz/lib/arm64/libguard.so (guard_check+32)",
            "10-16 10:00:00.000 1234 1234 F libc: Fatal signal 11 (SIGSEGV), pid 1234",
        ]
        dm.baseline = {"available": True, "alive_at_end": True}
        check = AntiFridaCheck(dm)
        with mock.patch("checks.anti_frida.OBSERVATION_POLL_INTERVAL", 0.0):
            res = check.check_frida_detection_in_app(
                FakeSession(messages=[]), window=2, pid=1234,
                package_name="com.app", logcat_mark=0,
            )
        assert res["vulnerable"] is False
        assert res["death_classification"] == "rasp_reaction"
        assert any(s.startswith("app_terminated") for s in res["detection_methods_found"])

    def test_crash_without_backtrace_is_inconclusive_even_with_baseline(self):
        """Crash sem backtrace capturado não vira "app bloqueou a auditoria"."""
        dm = mock.MagicMock()
        dm.is_app_alive.return_value = False
        dm.capture_death_cause.return_value = {
            "evidence": [], "signal": "SIGSEGV", "summary": "sinal fatal SIGSEGV",
        }
        dm.logcat_since.return_value = [
            "10-16 10:00:00.000 1234 1234 F libc: Fatal signal 11 (SIGSEGV), pid 1234",
        ]
        dm.baseline = {"available": True, "alive_at_end": True}
        check = AntiFridaCheck(dm)
        with mock.patch("checks.anti_frida.OBSERVATION_POLL_INTERVAL", 0.0):
            res = check.check_frida_detection_in_app(
                FakeSession(messages=[]), window=2, pid=1234,
                package_name="com.app", logcat_mark=0,
            )
        assert res["observation_status"] == "crashed"
        assert res["death_classification"] == "instrumentation_crash"
        assert res["detected"] is False

    def test_crash_without_baseline_is_inconclusive(self):
        """Sem baseline não há como atribuir a causa da morte."""
        dm = mock.MagicMock()
        dm.is_app_alive.return_value = False
        dm.capture_death_cause.return_value = {
            "evidence": [], "signal": "SIGSEGV", "summary": "sinal fatal SIGSEGV",
        }
        dm.logcat_since.return_value = [
            "10-16 10:00:00.000 1234 1234 F libc: Fatal signal 11 (SIGSEGV), pid 1234",
        ]
        dm.baseline = {"available": False}
        check = AntiFridaCheck(dm)
        with mock.patch("checks.anti_frida.OBSERVATION_POLL_INTERVAL", 0.0):
            res = check.check_frida_detection_in_app(
                FakeSession(messages=[]), window=2, pid=1234,
                package_name="com.app", logcat_mark=0,
            )
        assert res["vulnerable"] is None
        assert res["observation_status"] == "crashed"
        assert res["death_classification"] == "instrumentation_crash"

    def test_baseline_death_is_not_rasp_detection(self):
        """Morte que já ocorre no baseline não é reação ao Frida."""
        dm = mock.MagicMock()
        dm.is_app_alive.return_value = False
        dm.capture_death_cause.return_value = {
            "evidence": [], "signal": None, "summary": "sem registro externo",
        }
        dm.logcat_since.return_value = [
            "10-16 10:00:00.000 1234 1234 I com.app: normal shutdown",
        ]
        dm.baseline = {"available": True, "alive_at_end": False}
        check = AntiFridaCheck(dm)
        with mock.patch("checks.anti_frida.OBSERVATION_POLL_INTERVAL", 0.0):
            res = check.check_frida_detection_in_app(
                FakeSession(messages=[]), window=2, pid=1234,
                package_name="com.app", logcat_mark=0,
            )
        assert res["death_classification"] == "baseline_death"
        assert res["observation_status"] == "baseline_death"
        assert res["vulnerable"] is None
        assert res["error"]

    def test_stealth_port_is_checked(self, fake_dm_factory):
        """A porta stealth real (não só 27042/27043) é procurada."""
        dm = fake_dm_factory(
            {"netstat -tlnp": "tcp 0 0 127.0.0.1:27999 0.0.0.0:* LISTEN"}
        )
        dm.frida_port = 27999
        res = AntiFridaCheck(dm).check_frida_ports()
        assert res["detected"] is True
        assert 27999 in res["ports_checked"]

    def test_detection_script_has_port_placeholder(self):
        """O script usa o placeholder para receber a porta real no load."""
        assert "__RASPILOT_FRIDA_PORT__" in DETECTION_SCRIPT


class TestBypassPhase:
    """A detecção não termina a auditoria: a evasão é medida à parte."""

    @staticmethod
    def _detection():
        return {
            "vulnerable": False,
            "detected": True,
            "observation_status": "ok",
            "detection_methods_found": ["native_strcmp: needle=/frida/runtime"],
            "strong_signals": [],
            "weak_signals": [],
            "app_alive_at_end": False,
            "session_unsafe": False,
        }

    @staticmethod
    def _patch_device(check):
        return [
            mock.patch.object(
                check, "check_frida_processes", return_value={"detected": True}
            ),
            mock.patch.object(
                check, "check_frida_ports", return_value={"detected": False}
            ),
            mock.patch.object(
                check, "check_frida_threads", return_value={"detected": False}
            ),
            mock.patch.object(
                check, "check_frida_libraries", return_value={"detected": False}
            ),
        ]

    def test_bypass_is_attempted_when_protection_is_detected(self):
        dm = mock.MagicMock()
        check = AntiFridaCheck(dm, mode="bypass")
        bypass = {
            "success": True,
            "method": "stealth",
            "app_alive_at_end": True,
            "neutralized": ["libc.memcmp ocultou marcador"],
            "bypass_logs": [],
            "detection_signals": [],
            "details": "app sobreviveu",
            "timestamp": "2026-10-27T00:00:00+00:00",
        }
        patches = self._patch_device(check)
        for item in patches:
            item.start()
        try:
            with mock.patch.object(
                check, "attempt_bypass", return_value=bypass
            ) as attempt:
                result = check.run_all(
                    None,
                    pid=1,
                    package_name="com.example.app",
                    app_detection=self._detection(),
                )
        finally:
            for item in reversed(patches):
                item.stop()
        attempt.assert_called_once()
        assert result["bypass_successful"] is True
        assert result["bypass_method"] == "stealth"
        status, summary = Reporter._status_for("anti_frida", result)
        assert status == "FALHOU"
        assert summary["bypass_successful"] is True

    def test_detect_mode_does_not_run_bypass(self):
        dm = mock.MagicMock()
        check = AntiFridaCheck(dm, mode="detect")
        patches = self._patch_device(check)
        for item in patches:
            item.start()
        try:
            with mock.patch.object(check, "attempt_bypass") as attempt:
                result = check.run_all(
                    None,
                    pid=1,
                    package_name="com.example.app",
                    app_detection=self._detection(),
                )
        finally:
            for item in reversed(patches):
                item.stop()
        attempt.assert_not_called()
        assert result["bypass_successful"] is None
        assert "modo detect" in result["bypass_skipped_reason"]

    def test_alive_app_without_evidence_is_inconclusive(self):
        """Só ter carregado stealth não é evidência de bypass exercitado."""
        dm = mock.MagicMock()
        dm.logcat_mark = None
        dm.last_spawn_package = "com.example.app"
        dm.last_spawn_pid = 321
        dm.is_app_alive.return_value = True
        check = AntiFridaCheck(dm, mode="bypass", no_java=True)
        with mock.patch(
            "checks.anti_frida.load_stealth",
            return_value=[("proc_filter.js", object())],
        ), mock.patch("checks.anti_frida.OBSERVATION_POLL_INTERVAL", 0.0):
            result = check.attempt_bypass("com.example.app", window=1)
        assert result["success"] is None
        assert result["method"] == "stealth"
        assert result["stealth_loaded"] == ["proc_filter.js"]
        dm.resume_app.assert_called_once()

    def test_neutralization_is_evidence_even_without_stealth_list(self):
        """Neutralização real é evidência de bypass, mesmo sem lista de stealth."""
        dm = mock.MagicMock()
        dm.logcat_mark = None
        dm.last_spawn_package = "com.example.app"
        dm.last_spawn_pid = 321
        dm.is_app_alive.return_value = True
        check = AntiFridaCheck(dm, mode="bypass", no_java=True)

        def fake_load(session, on_message=None, **kwargs):
            if on_message is not None:
                on_message({"type": "send", "payload": {
                    "type": "raspilot-neutralized",
                    "message": "libc.memcmp neutralizado",
                }}, None)
            return []

        with mock.patch(
            "checks.anti_frida.load_stealth", side_effect=fake_load
        ), mock.patch("checks.anti_frida.OBSERVATION_POLL_INTERVAL", 0.0):
            result = check.attempt_bypass("com.example.app", window=1)
        assert result["success"] is True
        assert result["neutralized"]

    def test_alive_without_stealth_or_evidence_is_inconclusive(self):
        """App vivo sem stealth e sem evidência => success=None."""
        dm = mock.MagicMock()
        dm.logcat_mark = None
        dm.last_spawn_package = "com.example.app"
        dm.last_spawn_pid = 321
        dm.is_app_alive.return_value = True
        check = AntiFridaCheck(dm, mode="bypass", no_java=True)
        with mock.patch("checks.anti_frida.load_stealth", return_value=[]), \
             mock.patch("checks.anti_frida.OBSERVATION_POLL_INTERVAL", 0.0):
            result = check.attempt_bypass("com.example.app", window=1)
        assert result["success"] is None
        assert "não exercitado" in result["skipped_reason"]

    def test_installed_hook_echo_is_not_evidence(self):
        """Self-report de hook instalado sozinho não vence o bypass."""
        dm = mock.MagicMock()
        dm.logcat_mark = None
        dm.last_spawn_package = "com.example.app"
        dm.last_spawn_pid = 321
        dm.is_app_alive.return_value = True
        check = AntiFridaCheck(dm, mode="bypass", no_java=True)

        def fake_load(session, on_message=None, **kwargs):
            if on_message is not None:
                on_message({"type": "send", "payload": {
                    "type": "raspilot-bypass",
                    "message": "libc.strstr hookado",
                }}, None)
            return []

        with mock.patch(
            "checks.anti_frida.load_stealth", side_effect=fake_load
        ), mock.patch("checks.anti_frida.OBSERVATION_POLL_INTERVAL", 0.0), \
             mock.patch("checks.anti_frida.POST_WINDOW_RECHECK_SECONDS", 0.0):
            result = check.attempt_bypass("com.example.app", window=1)
        assert result["success"] is None
        assert "não exercitado" in result["skipped_reason"]

    def test_script_errors_downgrade_bypass(self):
        """Erros de script impedem afirmar que a evasão venceu."""
        dm = mock.MagicMock()
        dm.logcat_mark = None
        dm.last_spawn_package = "com.example.app"
        dm.last_spawn_pid = 321
        dm.is_app_alive.return_value = True
        check = AntiFridaCheck(dm, mode="bypass", no_java=True)

        def fake_load(session, on_message=None, **kwargs):
            if on_message is not None:
                on_message({"type": "send", "payload": {
                    "type": "raspilot-script-error",
                    "message": "hook nativo falhou",
                }}, None)
            return []

        with mock.patch(
            "checks.anti_frida.load_stealth", side_effect=fake_load
        ), mock.patch("checks.anti_frida.OBSERVATION_POLL_INTERVAL", 0.0), \
             mock.patch("checks.anti_frida.POST_WINDOW_RECHECK_SECONDS", 0.0):
            result = check.attempt_bypass("com.example.app", window=1)
        assert result["success"] is None
        assert result["script_errors"]

    def test_package_name_with_frida_token_is_not_hidden(self):
        """O nome do próprio app não é artefato de instrumentação."""
        # O package name é removido antes da busca, então o termo
        # isolado dentro dele não vira detecção.
        assert _contains_token(
            "/data/app/com.example.frida-1/base.apk", "frida",
            ignore="com.example.frida",
        ) is False
        assert _contains_token(
            "/data/local/tmp/frida-server", "frida"
        ) is True
        # O script de observação remove o package antes de casar.
        assert "withoutTargetPackage" in DETECTION_SCRIPT

    def test_bypass_loads_java_phase_after_resume(self):
        """A segunda fase instala os hooks Java com a bridge."""
        dm = mock.MagicMock()
        dm.logcat_mark = None
        dm.last_spawn_package = "com.example.app"
        dm.last_spawn_pid = 321
        dm.is_app_alive.return_value = True
        check = AntiFridaCheck(dm, mode="bypass", no_java=False)
        calls = []

        def fake_load_file(session, path, on_message=None, **kwargs):
            calls.append((path, kwargs))
            return object()

        with mock.patch(
            "checks.anti_frida.load_stealth", return_value=[]
        ), mock.patch(
            "checks.anti_frida.load_script_file", side_effect=fake_load_file
        ), mock.patch("checks.anti_frida.OBSERVATION_POLL_INTERVAL", 0.0), \
             mock.patch("checks.anti_frida.POST_WINDOW_RECHECK_SECONDS", 0.0):
            check.attempt_bypass("com.example.app", window=1)
        java_calls = [
            kwargs for _, kwargs in calls
            if kwargs.get("name") == "raspilot-frida-bypass-java"
        ]
        assert java_calls
        assert java_calls[0].get("with_java_bridge") is True

    def test_bypass_attempts_pre_resume_boot_java(self):
        """A fase Java boot é tentada antes do resume, sem bloquear o fluxo."""
        dm = mock.MagicMock()
        dm.logcat_mark = None
        dm.last_spawn_package = "com.example.app"
        dm.last_spawn_pid = 321
        dm.is_app_alive.return_value = True
        check = AntiFridaCheck(dm, mode="bypass", no_java=False)
        order = []
        dm.resume_app.side_effect = lambda: order.append("resume")

        def fake_load_file(session, path, on_message=None, **kwargs):
            order.append(kwargs.get("name") or path)
            return object()

        with mock.patch(
            "checks.anti_frida.load_stealth", return_value=[]
        ), mock.patch(
            "checks.anti_frida.load_script_file", side_effect=fake_load_file
        ), mock.patch("checks.anti_frida.OBSERVATION_POLL_INTERVAL", 0.0), \
             mock.patch("checks.anti_frida.POST_WINDOW_RECHECK_SECONDS", 0.0):
            result = check.attempt_bypass("com.example.app", window=1)
        assert "raspilot-frida-bypass-boot" in order
        assert order.index("raspilot-frida-bypass-boot") < order.index("resume")
        assert result["boot_java_loaded"] is True
        assert result["boot_java_error"] is None

    def test_boot_java_failure_falls_back_to_post_resume(self):
        """Falha na fase boot não impede a fase Java pós-resume."""
        dm = mock.MagicMock()
        dm.logcat_mark = None
        dm.last_spawn_package = "com.example.app"
        dm.last_spawn_pid = 321
        dm.is_app_alive.return_value = True
        check = AntiFridaCheck(dm, mode="bypass", no_java=False)
        calls = []

        def fake_load_file(session, path, on_message=None, **kwargs):
            name = kwargs.get("name") or path
            calls.append(name)
            if name == "raspilot-frida-bypass-boot":
                raise RuntimeError("bridge ainda não pronta")
            return object()

        with mock.patch(
            "checks.anti_frida.load_stealth", return_value=[]
        ), mock.patch(
            "checks.anti_frida.load_script_file", side_effect=fake_load_file
        ), mock.patch("checks.anti_frida.OBSERVATION_POLL_INTERVAL", 0.0), \
             mock.patch("checks.anti_frida.POST_WINDOW_RECHECK_SECONDS", 0.0):
            result = check.attempt_bypass("com.example.app", window=1)
        assert "raspilot-frida-bypass-java" in calls
        assert result["boot_java_loaded"] is False
        assert "bridge ainda não pronta" in result["boot_java_error"]
        assert result["java_load_error"] is None

    def test_post_window_grace_is_bounded_and_long_enough(self):
        """Kills assíncronos têm uma janela de graça de 3–5s."""
        assert 3.0 <= POST_WINDOW_RECHECK_SECONDS <= 5.0
        assert 0.0 < PRE_RESUME_JAVA_TIMEOUT <= 5.0

    def test_death_during_bypass_is_resistance_when_attributed(self):
        dm = mock.MagicMock()
        dm.logcat_mark.return_value = 0
        dm.logcat_since.return_value = [
            "10-16 10:00:00.000 321 321 E com.example.app: "
            "module libfrida-agent.so loaded",
        ]
        dm.last_spawn_package = "com.example.app"
        dm.last_spawn_pid = 321
        dm.is_app_alive.return_value = False
        check = AntiFridaCheck(dm, mode="bypass", no_java=True)
        with mock.patch("checks.anti_frida.load_stealth", return_value=[]), \
             mock.patch("checks.anti_frida.OBSERVATION_POLL_INTERVAL", 0.0):
            result = check.attempt_bypass("com.example.app", window=1)
        assert result["success"] is False
        assert "resistiu" in result["details"]

    def test_death_without_rasp_attribution_is_inconclusive(self):
        """Morte sem categoria/atribuição RASP não vira 'proteção resistiu'."""
        dm = mock.MagicMock()
        dm.logcat_mark = None
        dm.last_spawn_package = "com.example.app"
        dm.last_spawn_pid = 321
        dm.is_app_alive.return_value = False
        check = AntiFridaCheck(dm, mode="bypass", no_java=True)
        with mock.patch("checks.anti_frida.load_stealth", return_value=[]), \
             mock.patch("checks.anti_frida.OBSERVATION_POLL_INTERVAL", 0.0):
            result = check.attempt_bypass("com.example.app", window=1)
        assert result["success"] is None
        assert "inconclusivo" in result["details"]
