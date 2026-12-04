"""Testes do analisador de logcat (evidências independentes de RASP)."""

from __future__ import annotations

from unittest import mock

from logcat_analyzer import (
    analyze_logcat,
    analyze_since,
    classify_crash_origin,
    format_evidence,
    get_logcat_mark,
    has_high_confidence,
    high_categories_for,
)


class TestToolAndOperatorLogAttribution:
    """Log da própria ferramenta e do framework do operador não é evidência do app.

    A distinção é pela TAG da linha: o módulo do RASPilot e o framework
    de hooking logam com a tag própria, enquanto o app reage com a tag
    dele — mesmo que o corpo mencione "xposed".
    """

    EVT_READY = (
        "10-16 10:00:00.000 1234 1234 I RASPilotModule: EVT|ready|module|"
        "handleLoadPackage|pkg=com.app hook=off root=bypass tamper=off "
        "emu=off proxy=off label=root-bypass"
    )
    OPERATOR_BRIDGE_STACK = (
        "10-16 10:00:00.000 1234 1235 E VectorLegacyBridge: "
        "at Ir.iT.FXmqEgoz.MF.URXa.XposedBridge$LegacyApiSupport.handleBefore"
        "(r8-map-id-4e8fef884aca59aee337e225c9e17b9fd6ff1da7e14ff4119d1b2d3bae432287:25)"
    )

    def test_module_ready_line_is_never_high_confidence(self):
        """A linha de ready do módulo cita o alvo e contém "tamper" (verbo
        de detecção): sem a marcação tool:*, ela subia para confiança
        alta e inflamava o veredito com log da própria auditoria."""
        res = analyze_logcat([self.EVT_READY], package="com.app", pid=1234)
        high = {s["category"] for s in res["security_signals"]
                if s["confidence"] == "high"}
        assert high == set()
        assert res["high_categories"] == {}
        tool = [s for s in res["security_signals"]
                if s["category"].startswith("tool:")]
        assert tool, "a linha deve aparecer como contexto tool:*"
        assert all(s["confidence"] == "low" for s in tool)
        assert res["has_rasp_evidence"] is False

    def test_operator_bridge_stack_is_downgraded(self):
        """Stack do framework do operador casa o padrão alto de hooking
        ("XposedBridge") direto: sem downgrade, virava reação do app."""
        res = analyze_logcat(
            [self.OPERATOR_BRIDGE_STACK], package="com.app", pid=1234
        )
        hooking = [
            s for s in res["security_signals"]
            if "hooking" in s["category"]
        ]
        assert hooking, "a linha deve aparecer como contexto"
        assert all(
            s["category"].startswith("operator:") and s["confidence"] == "low"
            for s in hooking
        )
        assert res["high_categories"] == {}
        assert res["has_rasp_evidence"] is False

    def test_app_reaction_mentioning_xposed_stays_high(self):
        """A reação do app ("detected xposed framework") continua sendo
        evidência alta — a tag é do app, não do operador."""
        line = (
            "10-16 10:00:00.000 1234 1234 I com.app : detected xposed framework"
        )
        res = analyze_logcat([line], package="com.app", pid=1234)
        assert res["has_rasp_evidence"] is True
        assert res["high_categories"].get("hooking")

    def test_platform_root_noise_is_not_a_root_signal(self):
        """Ruído de plataforma ("root =" do SoLoader, "root view" do
        React Native) não gera nem evidência nem contexto de root."""
        lines = [
            "10-16 10:00:00.000 1234 1234 I SoLoader: Preparing SO source: "
            "DirectorySoSource[root = /vendor/lib64 flags = 2]",
            "10-16 10:00:01.000 1234 1234 I ReactNative: [GESTURE HANDLER] "
            "Initialize gesture handler for root view "
            "com.facebook.react.runtime.ReactSurfaceView{bf98363 V.E......}",
        ]
        res = analyze_logcat(lines, package="com.app", pid=1234)
        root_signals = [
            s for s in res["security_signals"] + res["context_signals"]
            if "root" in s["category"]
        ]
        assert root_signals == []
        assert res["has_rasp_evidence"] is False


class TestAnalyzeLogcat:
    """Classificação de morte, segurança e TLS no logcat."""

    def test_death_signal_and_security_signal(self):
        """SIGKILL junto de mensagem de segurança vira reação do RASP."""
        lines = [
            "10-16 10:00:00.000  1234  1234 I com.app : detected frida-server",
            "10-16 10:00:01.000   857   857 I Zygote  : Process 1234 exited due to signal 9",
        ]
        res = analyze_logcat(lines, package="com.app", pid=1234)
        assert res["available"] is True
        assert res["death"]["detected"] is True
        assert res["death"]["signal"] == "SIGKILL"
        assert res["has_rasp_evidence"] is True
        assert any(s["category"] == "frida" for s in res["security_signals"])
        assert res["suggestions"]

    def test_crash_without_security_is_not_rasp(self):
        """Crash nativo sem mensagem de segurança não é evidência RASP."""
        lines = [
            "10-16 10:00:00.000  1234  1234 F libc    : Fatal signal 11 (SIGSEGV), "
            "pid 1234 (com.app)",
        ]
        res = analyze_logcat(lines, package="com.app", pid=1234)
        assert res["death"]["detected"] is True
        assert res["death"]["kind"] == "crash"
        assert res["has_rasp_evidence"] is False
        assert any("crash" in s for s in res["suggestions"])

    def test_generic_security_from_other_app_is_ignored(self):
        """Termo genérico de outro app não conta sem citar o alvo."""
        lines = [
            "10-16 10:00:00.000  9999  9999 I OtherApp: security detected threat",
        ]
        res = analyze_logcat(lines, package="com.app", pid=1234)
        assert res["security_signals"] == []
        assert res["has_rasp_evidence"] is False

    def test_tls_errors_are_captured(self):
        """Erros de certificado/pinning são reportados separadamente."""
        lines = [
            "10-16 10:00:00.000  1234  1234 E com.app : SSLHandshakeException: "
            "Certificate pinning failure",
        ]
        res = analyze_logcat(lines, package="com.app", pid=1234)
        assert res["tls_errors"]
        assert res["has_rasp_evidence"] is True
        assert any("TLS" in s for s in res["suggestions"])

    def test_unavailable_when_no_lines(self):
        """Sem linhas o resultado é explicitamente indisponível."""
        res = analyze_logcat([], package="com.app", pid=1)
        assert res["available"] is False
        assert res["summary"] == "logcat indisponível"

    def test_target_lines_are_captured(self):
        """Linhas que citam o pacote ficam disponíveis para o relatório."""
        lines = ["10-16 10:00:00.000  1234  1234 I com.app : starting"]
        res = analyze_logcat(lines, package="com.app", pid=1234)
        assert res["target_lines"] == ["10-16 10:00:00.000 1234 1234 I com.app : starting"]


class TestPidScopedAttribution:
    """Atribuição de linha por pid: instância residual não contamina a fase.

    Uma instância anterior do mesmo app pode continuar rodando em
    segundo plano (spawn anterior sem force-stop) e logar com o mesmo
    package name. A linha dela tem pid de emissor diferente do alvo — e
    não deve sustentar veredito da fase observada.
    """

    def test_stale_instance_line_is_not_attributed(self):
        """Linha de outro processo do mesmo pacote não entra como evidência."""
        lines = [
            # instância residual (fase anterior) detectando frida
            "10-16 10:00:01.000 4242 4242 I RASP: frida-server detected",
            # instância observada na fase atual
            "10-16 10:00:02.000 5678 5678 I RASP: frida-server detected",
        ]
        res = analyze_logcat(lines, package="com.app", pid=5678)
        frida = [s for s in res["security_signals"] if s["category"] == "frida"]
        assert frida, "a linha do processo observado deve ser mantida"
        assert all(s["line"].split()[3] == "5678" for s in frida), frida

    def test_stale_instance_death_is_not_attributed(self):
        """Morte da instância residual não vira morte da fase atual."""
        lines = [
            "10-16 10:00:03.000 1520 1570 I ActivityManager: "
            "Process com.app (pid 4242) has died",
        ]
        res = analyze_logcat(lines, package="com.app", pid=5678)
        assert res["death"]["detected"] is False

    def test_system_kill_of_target_pid_is_kept(self):
        """am_kill do sistema citando o pid alvo continua sendo evidência."""
        lines = [
            "10-16 10:00:03.000 1520 1570 W ActivityManager: "
            "Killing 5678:com.app/10008 (adj 0): root detected",
        ]
        res = analyze_logcat(lines, package="com.app", pid=5678)
        assert res["death"]["detected"] is True

    def test_message_of_target_pid_is_kept(self):
        """Tombstone/exit do Zygote citando o pid alvo no corpo conta."""
        lines = [
            # emissor é o Zygote (1520), mas o corpo cita o pid alvo
            "10-16 10:00:01.000 1520 1570 I Zygote  : Process 5678 exited "
            "due to signal 9",
        ]
        res = analyze_logcat(lines, package="com.app", pid=5678)
        assert res["death"]["detected"] is True
        assert res["death"]["signal"] == "SIGKILL"

    def test_app_own_line_without_pid_in_body_is_kept(self):
        """Linha emitida pelo próprio processo alvo conta mesmo sem corpo."""
        lines = [
            "10-16 10:00:02.000 5678 5678 I SomeTag: running checks",
        ]
        res = analyze_logcat(lines, package="com.app", pid=5678)
        assert res["target_lines"]

    def test_without_pid_the_package_still_matches(self):
        """Sem pid conhecido, o critério por pacote é mantido."""
        lines = [
            "10-16 10:00:01.000 4242 4242 I SecurityService: "
            "com.app reports frida-server detected",
        ]
        res = analyze_logcat(lines, package="com.app")
        assert any(s["category"] == "frida" for s in res["security_signals"])
        assert res["target_lines"]


class TestParsingFormatsAndEvidence:
    """Tolerância a formatos de logcat e evidência de alta confiança."""

    def test_events_brief_format_is_attributed(self):
        """Linha do buffer events em formato brief cita o pid do alvo."""
        lines = ["I/am_proc_died( 5678): [0,5678,com.app,1]"]
        res = analyze_logcat(lines, package="com.app", pid=5678)
        assert res["death"]["detected"] is True

    def test_renamed_loader_marker_in_crash_is_instrumentation(self):
        """Marcador libloader no backtrace aponta a instrumentação."""
        lines = [
            "10-16 10:00:00.000  1234  1234 F DEBUG   : pid: 1234, tid: 1234",
            "10-16 10:00:00.000  1234  1234 F DEBUG   : #00 pc 0000000000012345  "
            "/data/local/tmp/libloader64_v8.so",
        ]
        assert classify_crash_origin(lines, pid=1234) == "instrumentation"

    def test_renamed_loader_marker_is_agent_crash(self):
        """Crash citando o loader renomeado é falha da instrumentação."""
        lines = [
            "10-16 10:00:00.000  1234  1234 F libc    : Fatal signal 11 "
            "(SIGSEGV), code 1, fault addr 0x0 in tid 99 "
            "(com.app), pid 1234 (com.app), libloader64_v8.so",
        ]
        res = analyze_logcat(lines, package="com.app", pid=1234)
        assert res["agent_terminated"] is True

    def test_tls_bare_class_without_error_is_not_evidence(self):
        """Log de startup citando CertificatePinner não é falha de TLS."""
        lines = [
            "10-16 10:00:00.000  1234  1234 I com.app : CertificatePinner initialized",
            "10-16 10:00:00.000  1234  1234 I com.app : TrustManager ready",
        ]
        res = analyze_logcat(lines, package="com.app", pid=1234)
        assert res["tls_errors"] == []
        assert res["has_rasp_evidence"] is False

    def test_tls_bare_class_with_error_is_evidence(self):
        """Nome de classe com contexto de erro sustenta evidência de TLS."""
        lines = [
            "10-16 10:00:00.000  1234  1234 E com.app : CertificatePinner: "
            "pin verification failed",
        ]
        res = analyze_logcat(lines, package="com.app", pid=1234)
        assert res["tls_errors"]
        assert res["has_rasp_evidence"] is True

    def test_vendor_token_requires_word_boundary(self):
        """Palavra comum contendo token curto não vira log de vendor."""
        lines = [
            "10-16 10:00:00.000  1234  1234 I com.app : linkage initialized",
        ]
        res = analyze_logcat(lines, package="com.app", pid=1234)
        assert res["vendor_signals"] == []


class TestVectorSpecificHighConfidence:
    """Categoria de alta confiança só vale no vetor que a aceita."""

    def test_tls_does_not_sustain_proxy_or_emulator(self):
        lines = [
            "10-16 10:00:00.000  1234  1234 E com.app : "
            "SSLHandshakeException: Certificate pinning failure",
        ]
        analysis = analyze_logcat(lines, package="com.app", pid=1234)
        assert has_high_confidence(analysis) is True
        assert has_high_confidence(
            analysis, allowed_categories=("proxy", "vpn")
        ) is False
        assert has_high_confidence(
            analysis, allowed_categories=("emulator",)
        ) is False
        assert high_categories_for(analysis) == ["tls"]

    def test_tls_still_counts_for_ssl_pinning(self):
        lines = [
            "10-16 10:00:00.000  1234  1234 E com.app : "
            "CertificatePinner: pin verification failed",
        ]
        analysis = analyze_logcat(lines, package="com.app", pid=1234)
        assert has_high_confidence(
            analysis, allowed_categories=("tls",)
        ) is True

    def test_proxy_reaction_is_high_for_proxy_vector(self):
        lines = [
            "10-16 10:00:00.000  1234  1234 E com.app : "
            "proxy detected: blocking access",
        ]
        analysis = analyze_logcat(lines, package="com.app", pid=1234)
        assert has_high_confidence(
            analysis, allowed_categories=("proxy", "vpn")
        ) is True

    def test_frida_line_does_not_sustain_emulator(self):
        lines = [
            "10-16 10:00:00.000  1234  1234 I com.app : "
            "module libfrida-agent.so loaded",
        ]
        analysis = analyze_logcat(lines, package="com.app", pid=1234)
        assert has_high_confidence(
            analysis, allowed_categories=("emulator",)
        ) is False
        assert has_high_confidence(
            analysis, allowed_categories=("frida",)
        ) is True


class TestHelpers:
    """Helpers tolerantes a DeviceManager fake."""
    def test_get_logcat_mark_missing_api(self):
        """DeviceManager sem logcat_mark devolve None."""
        assert get_logcat_mark(object()) is None

    def test_get_logcat_mark_invalid_value(self):
        """Valor não inteiro é descartado."""
        dm = mock.MagicMock()
        dm.logcat_mark.return_value = "x"
        assert get_logcat_mark(dm) is None

    def test_analyze_since_handles_missing_api(self):
        """Sem logcat_since o resultado fica indisponível, sem exceção."""
        res = analyze_since(object(), None, package="com.app", pid=1)
        assert res["available"] is False

    def test_analyze_since_filters_non_list(self):
        """Retorno inesperado da API não quebra a análise."""
        dm = mock.MagicMock()
        dm.logcat_since.return_value = "not-a-list"
        res = analyze_since(dm, 1, package="com.app")
        assert res["available"] is False

    def test_format_evidence(self):
        """Evidências formatadas incluem morte, segurança e TLS."""
        analysis = {
            "death": {"detected": True, "kind": "kill", "signal": "SIGKILL",
                      "evidence": ["am_kill"]},
            "security_signals": [{"category": "frida", "line": "frida found"}],
            "tls_errors": ["SSLHandshakeException"],
        }
        evidence = format_evidence(analysis)
        assert any("logcat_death" in e for e in evidence)
        assert any("logcat_frida" in e for e in evidence)
        assert any("logcat_tls" in e for e in evidence)
