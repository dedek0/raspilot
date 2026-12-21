"""RASPilot — Verificação e bypass de SSL Pinning.

Detecta se o app alvo implementa SSL pinning (análise estática do APK)
e tenta contorná-lo em runtime injetando ``scripts/ssl_bypass.js``
via Frida, coletando evidências reais de interceptação.

Marca: RASPilot — Piloto Automático de Auditoria RASP para Android.
"""

from __future__ import annotations

import logging
import os
import tempfile
import threading
import time
import zipfile
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Dict, List, Optional, Tuple

from rich.console import Console

from checks.apk_utils import pull_apk, scan_apk
from checks.static import merge_pinning_detection, vector_view
from checks.stealth import PROC_FILTER_SCRIPT, load_stealth, unload_stealth
from logcat_analyzer import (
    analyze_since,
    classify_failure,
    format_evidence,
    get_logcat_mark,
)
from script_loader import load_script_file, safe_detach, safe_unload

if TYPE_CHECKING:  # evita import circular em tempo de importação
    from device_manager import DeviceManager

logger = logging.getLogger("raspilot.checks.ssl_pinning")

# Intervalo entre as consultas feitas durante a janela de observacao.
# Exposto como constante para que os testes nao dependam de esperar
# tempo real.
OBSERVATION_POLL_INTERVAL = 1.0

console = Console()

# Caminho do script de bypass relativo à raiz do projeto.
SSL_BYPASS_SCRIPT = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "scripts", "ssl_bypass.js"
)

# Script de rastreio de morte do processo (quem chama exit/kill e com
# que pilha) — observado junto com o bypass.
KILL_TRACE_SCRIPT = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "scripts", "kill_trace.js"
)

# Assinaturas estáticas: (tipo, [(needle_bytes, descrição), ...]).
# Ordem define a prioridade na classificação do tipo.
STATIC_SIGNATURES: List[Tuple[str, List[Tuple[bytes, str]]]] = [
    ("flutter", [
        (b"libflutter.so", "biblioteca libflutter.so empacotada"),
        (b"flutter_assets", "diretório flutter_assets"),
        (b"FlutterError", "símbolo Flutter no dex"),
    ]),
    ("okhttp", [
        (b"okhttp3/CertificatePinner", "classe okhttp3.CertificatePinner"),
        (b"CertificatePinner", "string CertificatePinner"),
        (b"okhttp3.internal.tls", "okhttp3 internal tls"),
    ]),
    ("trustkit", [
        (b"com.datatheorem.android.trustkit", "TrustKit package"),
        (b"TrustKit", "string TrustKit"),
        (b"PinningTrustManager", "PinningTrustManager do TrustKit"),
    ]),
    ("network_security_config", [
        (b"networkSecurityConfig", "atributo networkSecurityConfig no Manifest"),
        (b"network_security_config", "resource network_security_config"),
        (b"NetworkSecurityTrustManager", "NetworkSecurityTrustManager"),
        (b"RootTrustManager", "RootTrustManager do Android NSC"),
    ]),
    ("native", [
        (b"libconscrypt_jni.so", "lib conscrypt nativa"),
        (b"org.conscrypt", "provider Conscrypt"),
        (b"SSL_CTX_set_custom_verify", "BoringSSL custom_verify"),
        (b"boringssl", "string boringssl"),
        (b"PublicKeyPinner", "pinner nativo genérico"),
    ]),
]

# Trechos de log do ssl_bypass.js que comprovam interceptação REAL em
# runtime (diferente de mero "hook instalado"). O script separa os dois
# formatos: instalação usa "... hookado"/"... indisponível"; evidência
# usa "bypass (host)"/"interceptado"/"-> ..." — só esta lista conta para
# o veredito. "bypass (" inclui o parêntese de propósito: o nome do
# próprio script ("ssl_bypass.js carregado") nunca pode casar.
EVIDENCE_MARKERS = (
    "bypass (",
    "interceptado",
    "-> proceed()",
    "-> X509_V_OK",
    "-> SSL_VERIFY_NONE",
    "-> 0 (ok)",
    "-> true",
    "-> pin-set",
    "ignorado",
)

# Caminhos PIN-ESPECÍFICOS: somente estes, quando realmente exercitados,
# podem sustentar "pinning contornado". TrustManager, hostname verifier,
# CertificateChainCleaner e SSL_get_verify_result genéricos também
# disparam em qualquer app HTTPS sem pinning — por isso ficam como
# diagnóstico de tráfego TLS (tls_host_seen), nunca como vitória.
PIN_SPECIFIC_MARKERS = (
    "certificatepinner.check",
    "pinningtrustmanager",
    "trustkit",
    "pin-set",
    "pinset",
    "custom_verify",
    "ssl_ctx_set_custom_verify",
    "onreceivedsslerror",
    "flutter",
    "publickeypinner",
)

# Evidência estática FORTE de pinning: implementação/declaração de pin
# propriamente dita, não apenas a tecnologia de rede/framework.
PIN_STRONG_STATIC_TOKENS = (
    "pin-set",
    "certificate-pinning",
    "certificatepinner",
    "certificate pinner",
    "trustkit",
    "pinningtrustmanager",
    "ssl_ctx_set_custom_verify",
    "publickeypinner",
)

# Tecnologias que, sozinhas, só provam que o app carrega/usa a camada —
# não que ele fixa certificados. NSC sem <pin-set>, TrustManagers padrão,
# Conscrypt/BoringSSL e Flutter entram aqui.
PIN_WEAK_STATIC_TOKENS = (
    "flutter",
    "libflutter",
    "networksecurityconfig",
    "network_security_config",
    "networksecuritytrustmanager",
    "roottrustmanager",
    "conscrypt",
    "boringssl",
    "libconscrypt_jni",
    "ssl_ctx",
    "network security config",
)

# Lacunas de cobertura que o bypass universal NÃO fecha. Ficam explícitas
# no resultado (inclusive quando o bypass tem sucesso) para que o relatório
# não transforme "hook instalado" em "todo caminho de pinning foi testado".
SSL_COVERAGE_GAPS = (
    "Flutter: a BoringSSL estática só é coberta por símbolos exportados; "
    "builds sem SSL_get_verify_result/SNI exportados ficam parciais",
    "Cronet/QUIC/Chromium: módulos com BoringSSL embutido só entram após "
    "carregamento tardio e se expuserem símbolos de verificação",
    "WebView: a classe concreta do WebViewClient só é hookada após o setter "
    "ou a varredura de instâncias; páginas em processo isolado não são cobertas",
    "Pin/verificação implementados em código nativo próprio do app (fora de "
    "BoringSSL/OpenSSL) não são cobertos",
    "Sem sinal de resposta HTTP/página WebView concluída, a evidência é de "
    "hook pin-específico exercitado, não de um fluxo de app completo",
)


def _is_pin_evidence_log(log: str) -> bool:
    """Indica se uma linha de log prova um hook pin-específico exercitado.

    O log precisa conter um marcador de interceptação real (não apenas
    "hookado") e pertencer a um caminho que só existe para pinning.
    """
    text = (log or "").lower()
    if not any(marker in text for marker in EVIDENCE_MARKERS):
        return False
    return any(marker in text for marker in PIN_SPECIFIC_MARKERS)


def _flatten_pin_text(detection: Optional[dict], static_view: Optional[dict]) -> str:
    """Junta todo o texto de detecção/visão estática para classificação."""
    parts: List[str] = []
    if isinstance(detection, dict):
        parts.append(str(detection.get("type") or ""))
        parts.extend(str(item) for item in detection.get("evidence") or [])
        if detection.get("details"):
            parts.append(str(detection["details"]))
    if isinstance(static_view, dict):
        parts.extend(str(item) for item in static_view.get("techniques") or [])
        for item in static_view.get("findings") or []:
            if isinstance(item, dict):
                for key in ("value", "label", "evidence", "kind"):
                    if item.get(key):
                        parts.append(str(item[key]))
    return " ".join(parts).lower()


def _interpret_static_pinning(
    static_view: Optional[dict], detection: Optional[dict]
) -> Dict[str, object]:
    """Interpreta a evidência estática com o rigor do check de pinning.

    ``vector_view``/``merge_pinning_detection`` marcam NSC e TrustManagers
    padrão como confiança média, mas isso não prova ``<pin-set>``. A
    interpretação local rebaixa esses casos (e Flutter/Conscrypt) para
    "suspeito" sem alterar os arquivos estáticos.
    """
    detection = detection or {}
    view = static_view or {}
    present = bool(view.get("present")) or bool(detection.get("pinning_detected"))
    if not present:
        return {
            "present": False,
            "effective": False,
            "detected": False,
            "weak": False,
            "strong": False,
            "reason": None,
        }

    effective = (
        bool(view.get("effective"))
        if static_view is not None
        else bool(detection.get("pinning_detected"))
    )
    app_evidence = bool(view.get("app_evidence"))
    text = _flatten_pin_text(detection, static_view)
    strong = app_evidence or any(
        token in text for token in PIN_STRONG_STATIC_TOKENS
    )
    weak_tokens = any(token in text for token in PIN_WEAK_STATIC_TOKENS)
    downgraded = bool(effective and weak_tokens and not strong)
    detected = bool(effective and not downgraded)
    weak = bool(present and not detected)

    reason: Optional[str] = None
    if weak:
        if downgraded:
            reason = (
                "evidência estática apenas de tecnologia (Flutter/NSC/"
                "Conscrypt), sem <pin-set>/certificate-pinning ou código do "
                "app; pinning suspeito, não confirmado"
            )
        elif not effective:
            reason = (
                "evidência estática de pinning presente, mas sem confiança "
                "efetiva; pinning suspeito, não confirmado"
            )
        else:
            reason = (
                "evidência estática de pinning insuficiente; pinning "
                "suspeito, não confirmado"
            )
    return {
        "present": True,
        "effective": effective,
        "detected": detected,
        "weak": weak,
        "strong": strong,
        "reason": reason,
    }


def _has_anti_instrumentation(logcat: Optional[dict]) -> bool:
    """Indica reação anti-Frida/hooking/debug no logcat."""
    analysis = logcat or {}
    high = analysis.get("high_categories") or {}
    if any(name in high for name in ("frida", "hooking", "debug")):
        return True
    return bool(analysis.get("agent_terminated"))


def _is_instrumentation_death(
    logcat: Optional[dict], failure: Optional[dict]
) -> bool:
    """Indica morte causada pela instrumentação, não pela proteção do app."""
    kind = str((failure or {}).get("kind") or "unknown")
    if kind in (
        "rasp_agent_terminated",
        "start_timeout",
        "baseline_death",
        "instrumentation_crash",
    ):
        return True
    analysis = logcat or {}
    if analysis.get("agent_terminated"):
        return True
    return str(analysis.get("crash_origin") or "") == "instrumentation"


def _now_iso() -> str:
    """Retorna o timestamp atual em ISO8601 (UTC).

    Returns:
        Ex: ``'2026-10-14T18:00:00+00:00'``.
    """
    return datetime.now(timezone.utc).isoformat()


def _coverage_gaps(app_signals: Optional[List[str]] = None) -> List[str]:
    """Lacunas explícitas do bypass, ajustadas ao que foi observado.

    O sinal de atividade do app (página/HTTP concluída) remove a lacuna
    correspondente; as demais (Flutter/Cronet/QUIC/WebView isolada)
    continuam sempre visíveis.
    """
    gaps = list(SSL_COVERAGE_GAPS)
    if app_signals:
        gaps = [gap for gap in gaps if not gap.startswith("Sem sinal")]
    return gaps


class SSLPinningCheck:
    """Detecta SSL pinning no APK e tenta bypass via Frida."""

    def __init__(
        self,
        dm: "DeviceManager",
        mode: str = "bypass",
        no_java: bool = False,
        java_timeout: float = 30.0,
    ) -> None:
        """Inicializa o check com o gerenciador de dispositivo.

        Args:
            dm: Instância conectada de ``DeviceManager``.
            mode: ``detect``, ``bypass`` ou ``stealth``.
            no_java: Se True, não tenta carregar hooks Java.
            java_timeout: Tempo máximo de carga dos hooks Java de SSL,
                em segundos. O script cobre várias camadas (TrustManager,
                OkHttp, NetworkSecurityConfig, Conscrypt, WebView) e em
                apps com muitos classloaders a varredura pode levar mais
                que o padrão usado pelos demais checks.
        """
        self.dm = dm
        self.mode = mode
        self.no_java = no_java
        self.java_timeout = java_timeout

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------
    def _script_replacements(self, java_only: bool = False) -> Dict[str, str]:
        """Placeholders de configuração injetados nos scripts Frida."""
        value = getattr(self.dm, "frida_port", None)
        port = int(value) if isinstance(value, int) else 27999
        return {
            "__RASPILOT_FRIDA_PORT__": str(port),
            "__RASPILOT_FRIDA_PORT_HEX__": f"{port:04X}",
            "__RASPILOT_JAVA_ONLY__": "true" if java_only else "false",
            "__RASPILOT_PACKAGE_NAME__": getattr(self.dm, "last_spawn_package", None) or "",
        }

    # ------------------------------------------------------------------
    # Detecção estática
    # ------------------------------------------------------------------
    def _pull_apk(self, package_name: str, dest_dir: str) -> List[str]:
        """Baixa o(s) APK(s) do app para o host.

        Delega a :func:`checks.apk_utils.pull_apk` (compartilhado com o
        Anti-Hooking) — mantido como método para permitir mock nos testes.

        Args:
            package_name: Package name do app alvo.
            dest_dir: Diretório local de destino.

        Returns:
            Lista de caminhos locais dos APKs baixados (vazia se falhar).
        """
        return pull_apk(self.dm, package_name, dest_dir)

    def _scan_apk(self, apk_path: str) -> Dict[str, List[str]]:
        """Inspeciona o APK por assinaturas de SSL pinning.

        Delega a :func:`checks.apk_utils.scan_apk` com
        :data:`STATIC_SIGNATURES`.

        Args:
            apk_path: Caminho local do APK.

        Returns:
            Dict ``{tipo: [evidências]}`` apenas com tipos encontrados.

        Raises:
            zipfile.BadZipFile: se o arquivo não for um APK válido.
        """
        return scan_apk(apk_path, STATIC_SIGNATURES)

    def detect_pinning(
        self, package_name: str, apk_path: Optional[str] = None
    ) -> dict:
        """Detecta SSL pinning analisando o APK do app.

        Args:
            package_name: Package name do app alvo.
            apk_path: Caminho opcional de um APK local (pula o ``adb pull``).

        Returns:
            Dict com ``pinning_detected`` (bool), ``type``
            ('okhttp'|'trustkit'|'network_security_config'|'flutter'|
            'native'|'none'), ``evidence`` (lista legível) e, em erro,
            ``error``. Quando há vários tipos, o principal segue a
            prioridade okhttp > trustkit > flutter > nsc > native.
        """
        with tempfile.TemporaryDirectory(prefix="raspilot_apk_") as tmp:
            if apk_path:
                apks = [apk_path]
            else:
                apks = self._pull_apk(package_name, tmp)
                if not apks:
                    return {
                        "pinning_detected": False,
                        "type": "none",
                        "evidence": [],
                        "error": f"Não foi possível obter o APK de {package_name}",
                    }

            all_found: Dict[str, List[str]] = {}
            for apk in apks:
                try:
                    found = self._scan_apk(apk)
                except zipfile.BadZipFile as exc:
                    logger.warning("APK inválido: %s", exc)
                    continue
                for sig_type, evidences in found.items():
                    all_found.setdefault(sig_type, []).extend(evidences)

        if not all_found:
            return {
                "pinning_detected": False,
                "type": "none",
                "evidence": [],
                "details": "Nenhuma assinatura de SSL pinning encontrada no APK",
            }

        # Prioridade: flutter > okhttp > trustkit > nsc > native.
        priority = ["okhttp", "trustkit", "flutter", "network_security_config", "native"]
        chosen = sorted(all_found.keys(), key=lambda t: priority.index(t) if t in priority else 99)[0]
        evidence = [f"[{t}] {e}" for t, items in all_found.items() for e in items]

        result = {
            "pinning_detected": True,
            "type": chosen,
            "evidence": evidence,
            "all_types": sorted(all_found.keys()),
            "details": f"SSL pinning detectado (tipo principal: {chosen})",
        }
        logger.info("SSL pinning detectado: type=%s evidências=%s", chosen, evidence)
        return result

    # ------------------------------------------------------------------
    # Bypass dinâmico
    # ------------------------------------------------------------------
    def attempt_bypass(
        self, package_name: str, window: int = 12, interact: bool = False
    ) -> dict:
        """Tenta contornar o SSL pinning injetando o ssl_bypass.js.

        Espawna o app com Frida, carrega o script universal de bypass e
        coleta logs/console pela janela informada. Sucesso exige evidência
        real de interceptação (não apenas "hook instalado").

        Args:
            package_name: Package name do app alvo.
            window: Janela de observação em segundos.
            interact: Dispara eventos de entrada (``monkey``) durante a
                janela para exercitar telas e requisições TLS.

        Returns:
            Dict com ``success`` (bool), ``intercepted_hosts`` (lista),
            ``bypass_logs`` (lista), ``app_alive_at_end`` (bool) e
            ``error`` (str|None).
        """
        bypass_logs: List[str] = []
        intercepted_hosts: List[str] = []
        tls_hosts: List[str] = []
        pin_hosts: List[str] = []
        pin_kinds: List[str] = []
        app_signals: List[str] = []
        session = None
        script = None
        java_script = None
        proc_script = None
        kill_script = None
        java_load_error: Optional[str] = None
        stealth_loaded: List[tuple] = []
        died_after: Optional[int] = None

        def _remember_host(host: str) -> None:
            if host and host not in intercepted_hosts:
                intercepted_hosts.append(host)

        def on_message(message, data):  # noqa: ANN001 - assinatura frida
            if message.get("type") == "send":
                payload = message.get("payload", {})
                ptype = payload.get("type")
                if ptype == "ssl-bypass-host":
                    # Canal genérico: TrustManager/hostname verifier/
                    # SSL_get_verify_result. Diagnóstico de tráfego TLS.
                    host = str(payload.get("host", "") or "")
                    if host and host not in tls_hosts:
                        tls_hosts.append(host)
                    _remember_host(host)
                    return
                if ptype == "ssl-bypass-pin":
                    # Canal pin-específico: OkHttp CertificatePinner,
                    # TrustKit, <pin-set>, custom_verify, WebView SSL e
                    # Flutter. Só este canal pode provar unpinning.
                    host = str(payload.get("host", "") or "")
                    kind = str(payload.get("kind", "") or "pin")
                    if kind not in pin_kinds:
                        pin_kinds.append(kind)
                    if host:
                        if host not in pin_hosts:
                            pin_hosts.append(host)
                        if host not in tls_hosts:
                            tls_hosts.append(host)
                        _remember_host(host)
                    return
                if ptype == "ssl-app-signal":
                    # Sinal de atividade do app (página WebView concluída
                    # / resposta HTTP). Corrobora o fluxo, mas NÃO é
                    # evidência de pin: um app HTTPS sem pinning também
                    # produz este sinal.
                    host = str(payload.get("host", "") or "")
                    kind = str(payload.get("kind", "") or "app-signal")
                    entry = f"{kind}: {host}" if host else kind
                    if entry not in app_signals:
                        app_signals.append(entry)
                    return
                if ptype == "app-kill":
                    # Quem matou o processo (kill_trace.js) — diagnóstico.
                    msg = "app-kill: " + payload.get("message", "")
                    if msg and msg not in bypass_logs:
                        bypass_logs.append(msg)
                    return
                msg = payload.get("message", "")
                if msg and msg not in bypass_logs:
                    bypass_logs.append(msg)
            elif message.get("type") == "error":
                desc = message.get("description", "")
                if desc:
                    bypass_logs.append(f"[script-error] {desc}")

        logcat_mark = get_logcat_mark(self.dm)
        try:
            # Spawn suspenso: instala os hooks ANTES do app rodar, para
            # não perder validações de certificado da inicialização.
            session = self.dm.spawn_app(package_name, resume=False)
            if self.mode != "detect":
                # Em bypass/stealth a evasão anti-Frida precisa estar ativa:
                # sem ela o app pode encerrar antes de a requisição TLS
                # acontecer, e o probe SSL nunca é exercitado.
                stealth_loaded = load_stealth(
                    session,
                    on_message=on_message,
                    replacements=self._script_replacements(),
                    include_proc_filter=True,
                    load_native_frida=True,
                )
            # Fase 1 (antes do resume): hooks nativos SSL + filtro /proc,
            # sem bridge Java.
            script = load_script_file(
                session, SSL_BYPASS_SCRIPT, on_message=on_message,
                replacements=self._script_replacements(java_only=False),
                with_java_bridge=False,
                load_timeout=5.0,
            )
            proc_loaded = any(
                path == PROC_FILTER_SCRIPT for path, _ in stealth_loaded
            )
            if not proc_loaded:
                try:
                    proc_script = load_script_file(
                        session, PROC_FILTER_SCRIPT, on_message=on_message,
                        replacements=self._script_replacements(java_only=False),
                        with_java_bridge=False,
                        load_timeout=3.0,
                    )
                except Exception:
                    logger.warning("proc_filter.js indisponível", exc_info=True)
            self.dm.resume_app()
            pid = self.dm.last_spawn_pid
            # Fase 2 (após o resume): hooks Java de SSL.
            if self.no_java:
                java_load_error = None
            else:
                try:
                    java_script = load_script_file(
                        session, SSL_BYPASS_SCRIPT, on_message=on_message,
                        replacements=self._script_replacements(java_only=True),
                        with_java_bridge=True,
                        load_timeout=self.java_timeout,
                    )
                except Exception as exc:
                    java_load_error = str(exc)
                    logger.warning("Hooks Java SSL não carregaram: %s", exc)
                    safe_detach(session)
            if java_load_error is None:
                # Diagnóstico de kill carregado por último.
                try:
                    kill_script = load_script_file(
                        session, KILL_TRACE_SCRIPT, on_message=on_message,
                        load_timeout=3.0,
                    )
                except Exception:
                    logger.debug("kill_trace.js indisponível no bypass SSL", exc_info=True)
            if interact:
                use_drive = callable(getattr(self.dm, "drive_ui", None))
                driver = (
                    getattr(self.dm, "drive_ui", None)
                    if use_drive
                    else getattr(self.dm, "simulate_interaction", None)
                )
                if callable(driver):
                    def _drive() -> None:
                        try:
                            if use_drive:
                                driver(
                                    package_name, taps=4,
                                    timeout=max(30, window * 2),
                                )
                            else:
                                driver(
                                    package_name, events=25,
                                    timeout=max(30, window * 2),
                                )
                        except Exception:
                            logger.debug("Interação SSL falhou", exc_info=True)

                    threading.Thread(
                        target=_drive, name="raspilot-ssl-interact", daemon=True
                    ).start()
            for elapsed in range(max(1, int(window))):
                time.sleep(OBSERVATION_POLL_INTERVAL)
                if pid is not None and self.dm.is_app_alive(pid) is False:
                    died_after = elapsed + 1
                    logger.info(
                        "Processo %s encerrou durante o bypass SSL (~%ss)",
                        pid, died_after,
                    )
                    break
        except Exception as exc:
            logger.warning("Bypass SSL falhou", exc_info=True)
            pid = locals().get("pid") or self.dm.last_spawn_pid
            logcat = analyze_since(self.dm, logcat_mark, package_name, pid)
            failure = classify_failure(
                logcat,
                getattr(self.dm, "baseline", None),
                allowed_categories=("tls",),
            )
            app_alive: Optional[bool] = None
            death_cause = None
            if pid is not None:
                try:
                    value = self.dm.is_app_alive(pid)
                except Exception:
                    value = None
                app_alive = value if isinstance(value, bool) else None
            if app_alive is False:
                try:
                    death_cause = self.dm.capture_death_cause(
                        pid=pid, package=package_name
                    )
                except Exception:
                    logger.debug("Falha ao capturar morte no bypass SSL", exc_info=True)

            if app_alive is False:
                bypass_logs.append("app_terminated: processo morreu durante o bypass")
                if death_cause:
                    bypass_logs.append(
                        "death_cause: " + str(death_cause.get("summary", "?"))
                    )

            instrumentation_death = _is_instrumentation_death(logcat, failure)
            anti_instrumentation = _has_anti_instrumentation(logcat)
            blocked = bool(
                app_alive is False
                and failure.get("is_rasp")
                and not instrumentation_death
                and not anti_instrumentation
            )
            environment_blocked = bool(
                app_alive is False
                and (instrumentation_death or anti_instrumentation)
                and not pin_hosts
            )
            common = {
                "success": False,
                "blocked": blocked,
                "environment_blocked": environment_blocked,
                "intercepted_hosts": intercepted_hosts,
                "tls_host_seen": tls_hosts,
                "pin_bypassed": pin_hosts,
                "pin_evidence": bool(pin_hosts or pin_kinds),
                "tls_observed": bool(tls_hosts),
                "bypass_logs": bypass_logs,
                "effective_logs": [],
                "app_alive_at_end": app_alive,
                "app_signals": list(app_signals),
                "app_signal_observed": bool(app_signals),
                "coverage_gaps": _coverage_gaps(app_signals),
                "death_cause": death_cause,
                "logcat": logcat,
                "logcat_evidence": format_evidence(logcat),
            }

            # Reação do RASP durante o carregamento: o pinning resistiu
            # (inclusive quando o agente foi derrubado e o app sobreviveu).
            if failure.get("is_rasp") and not environment_blocked:
                common["error"] = None
                return common

            kind = str(failure.get("kind", "unknown"))
            if environment_blocked:
                error = (
                    "o app encerrou por reação anti-instrumentação/anti-Frida "
                    f"({kind}); ambiente/inconclusivo, não é veredito de pinning"
                )
            elif kind == "start_timeout":
                error = (
                    "app morto por ActivityManager start timeout durante o bypass "
                    "(instrumentação); reduza o trabalho antes do resume"
                )
            elif kind == "baseline_death":
                error = "app encerrou no baseline sem instrumentação; bypass inconclusivo"
            elif kind == "instrumentation_crash":
                error = (
                    "app encerrou por crash/ANR sem evidência de segurança no logcat "
                    "(possível crash da instrumentação)"
                )
            else:
                error = str(exc)
            common["error"] = error
            return common
        finally:
            safe_unload(script)
            safe_unload(java_script)
            safe_unload(proc_script)
            safe_unload(kill_script)
            unload_stealth(stealth_loaded)
            if session is not None:
                safe_detach(session)

        if died_after is not None:
            bypass_logs.append(
                f"app_terminated: processo encerrou ~{died_after}s após resume"
            )
            try:
                death_cause = self.dm.capture_death_cause(
                    pid=pid, package=package_name
                )
                bypass_logs.append(
                    "death_cause: " + str(death_cause.get("summary", "?"))
                )
            except Exception:
                logger.debug("Falha ao capturar causa da morte", exc_info=True)
                death_cause = None
        else:
            death_cause = None

        # Liveness explícita: só True libera sucesso. None/indisponível é
        # inconclusivo, nunca "vivo por omissão".
        if died_after is not None:
            alive: Optional[bool] = False
        else:
            alive = None
            current_pid = locals().get("pid")
            if not isinstance(current_pid, int) or isinstance(current_pid, bool):
                # O spawn fake/alguns fluxos não publicam last_spawn_pid;
                # tenta resolver o pid corrente pelo package antes de
                # declarar a liveness desconhecida.
                getter = getattr(self.dm, "get_app_pid", None)
                if callable(getter):
                    try:
                        candidate = getter(package_name)
                    except Exception:
                        candidate = None
                    if isinstance(candidate, int) and not isinstance(
                        candidate, bool
                    ):
                        current_pid = candidate
            if isinstance(current_pid, int) and not isinstance(
                current_pid, bool
            ):
                pid = current_pid
                try:
                    value = self.dm.is_app_alive(current_pid)
                except Exception:
                    value = None
                if isinstance(value, bool):
                    alive = value

        # Logs de bypass efetivo são úteis como diagnóstico, mas NÃO
        # provam interceptação: hooks nativos de configuração podem ser
        # instalados sem que nenhuma conexão pinada seja contornada.
        effective = [
            log for log in bypass_logs
            if any(marker in log for marker in EVIDENCE_MARKERS)
        ]
        # Compatibilidade com emissores antigos que só mandavam
        # "ssl-bypass-host": promove o host a pin-específico apenas se um
        # log de hook pin-específico citar esse mesmo host.
        pin_logs = [log for log in bypass_logs if _is_pin_evidence_log(log)]
        for host in tls_hosts:
            if host not in pin_hosts and any(host in log for log in pin_logs):
                pin_hosts.append(host)

        logcat = analyze_since(
            self.dm, logcat_mark, package_name, locals().get("pid")
        )
        tls_errors = list(logcat.get("tls_errors") or [])
        pin_bypassed = bool(pin_hosts)
        tls_observed = bool(tls_hosts)

        # Veredito estrito: só um caminho pin-específico exercitado, com
        # app comprovadamente vivo, sustenta "pinning contornado".
        success = bool(pin_bypassed and alive is True)
        if pin_bypassed:
            evidence_strength = "pin"
        elif tls_observed:
            evidence_strength = "tls_only"
        elif effective:
            evidence_strength = "config_only"
        else:
            evidence_strength = "none"

        failure = classify_failure(
            logcat,
            getattr(self.dm, "baseline", None),
            allowed_categories=("tls",),
        )
        death_kind = str(failure.get("kind", "unknown"))
        instrumentation_death = _is_instrumentation_death(logcat, failure)
        anti_instrumentation = _has_anti_instrumentation(logcat)
        # Só é "o app bloqueou o pinning" quando a morte é atribuível ao
        # RASP e NÃO a anti-Frida/instrumentação. Morte por reação à
        # instrumentação é ambiente/inconclusiva para o veredito de pin.
        blocked = bool(
            alive is False
            and failure.get("is_rasp")
            and not instrumentation_death
            and not anti_instrumentation
        )
        environment_blocked = bool(
            alive is False
            and (instrumentation_death or anti_instrumentation)
            and not pin_bypassed
        )
        error: Optional[str] = None
        if alive is True and java_load_error and not pin_bypassed:
            # OkHttp/TrustManager são Java; sem esses hooks o bypass não
            # pode ser confirmado, mesmo com hooks nativos ativos.
            success = False
            error = f"hooks Java de SSL não carregaram: {java_load_error}"
        elif alive is False:
            success = False
            if blocked:
                error = (
                    "o app bloqueou o bypass de SSL: encerrou durante a "
                    "execução do bypass (reação do RASP)"
                )
            elif environment_blocked:
                error = (
                    "o app encerrou por reação anti-instrumentação/anti-Frida "
                    f"({death_kind}); ambiente/inconclusivo, não é veredito "
                    "de pinning"
                )
            elif instrumentation_death:
                error = (
                    "o app encerrou o agente de instrumentação durante o "
                    "bypass de SSL; resultado inconclusivo"
                )
            else:
                error = (
                    "app encerrou durante o bypass de SSL sem reação RASP "
                    f"atribuível ({death_kind}); resultado inconclusivo"
                )
        elif alive is None:
            success = False
            error = (
                "liveness do app desconhecida ao fim do bypass de SSL; "
                "resultado inconclusivo"
            )
        if error is None and tls_errors and not pin_bypassed:
            # Erro de TLS/pinning no logcat sem caminho pin-específico
            # exercitado: não houve sucesso do app e o handshake falhou.
            success = False
            error = (
                "erros de TLS/pinning no logcat sem evidência de bypass "
                "pin-específico; handshake não foi contornado"
            )

        result = {
            "success": success,
            "blocked": blocked,
            "environment_blocked": environment_blocked,
            "intercepted_hosts": intercepted_hosts,
            "tls_host_seen": tls_hosts,
            "pin_bypassed": pin_hosts,
            "pin_evidence": bool(pin_hosts or pin_kinds),
            "tls_observed": tls_observed,
            "bypass_logs": bypass_logs,
            "effective_logs": effective,
            "evidence_strength": evidence_strength,
            "app_alive_at_end": alive,
            "app_signals": list(app_signals),
            "app_signal_observed": bool(app_signals),
            "coverage_gaps": _coverage_gaps(app_signals),
            "death_cause": death_cause,
            "logcat": logcat,
            "logcat_evidence": format_evidence(logcat),
            "java_load_error": java_load_error,
            "java_skipped": bool(self.no_java),
            "stealth_used": bool(stealth_loaded),
            "error": error,
        }
        logger.info(
            "SSL bypass: success=%s pin_hosts=%s tls_hosts=%s strength=%s",
            success, pin_hosts, tls_hosts, evidence_strength,
        )
        return result

    # ------------------------------------------------------------------
    # Consolidação
    # ------------------------------------------------------------------
    def run_all(
        self,
        package_name: str,
        apk_path: Optional[str] = None,
        window: int = 12,
        precomputed_bypass: Optional[dict] = None,
        static_profile: Optional[dict] = None,
    ) -> dict:
        """Combina detecção estática e tentativa de bypass.

        Se ``pinning_detected=False``, ``bypass_successful`` é ``None``
        (não aplicável).

        Args:
            package_name: Package name do app alvo.
            apk_path: Caminho opcional de APK local para análise.
            window: Janela de observação do bypass em segundos.
            precomputed_bypass: Bypass combinado pré-calculado.
            static_profile: Perfil estático do APK (opcional); acrescenta
                manifesto decodificado, TrustManagers e xrefs do ASC.

        Returns:
            Dict com ``pinning_detected``, ``pinning_type``,
            ``bypass_successful`` (bool|None), ``evidence`` (lista) e
            ``bypass_details`` (dict|None) e ``timestamp``.
        """
        static_view = vector_view(static_profile, "pinning")
        if static_view is not None:
            # O perfil já inclui a varredura de bytes (com confiança
            # calibrada) + ASC; evita a varredura duplicada e não trata
            # Flutter/Conscrypt como pinning.
            detection = merge_pinning_detection({}, static_view)
        else:
            detection = self.detect_pinning(package_name, apk_path=apk_path)
        static_analysis = (
            {
                "engine": static_view.get("engine"),
                "version": static_view.get("version"),
                "vector": "pinning",
                "present": bool(static_view.get("effective", static_view.get("present"))),
                "confidence": static_view.get("confidence"),
                "owners": static_view.get("owners") or {},
                "app_evidence": bool(static_view.get("app_evidence")),
                "coverage": static_view.get("coverage"),
            }
            if static_view is not None
            else None
        )
        static_eval = _interpret_static_pinning(static_view, detection)
        detected = bool(static_eval.get("detected"))
        weak_static = bool(static_eval.get("weak"))

        # Falha ao obter/analisar o APK é inconclusiva, não "sem pinning".
        if detection.get("error"):
            return {
                "pinning_detected": False,
                "pinning_type": "none",
                "bypass_successful": None,
                "evidence": [],
                "bypass_details": None,
                "detection": detection,
                "static_analysis": static_analysis,
                "error": str(detection["error"]),
                "timestamp": _now_iso(),
            }

        if not detected:
            coverage = (static_view or {}).get("coverage") or {}
            gaps = coverage.get("possible_gaps") or []
            native_gap = any(
                "nativ" in str(gap).lower() or "boring" in str(gap).lower()
                for gap in gaps
            )
            weak_reason = str(
                static_eval.get("reason")
                or "evidência estática de pinning fraca; resultado inconclusivo"
            )
            if weak_static:
                # Evidência estática presente mas não efetiva: nunca N/A
                # nem "sem pinning". É suspeita explícita (SKIP). Só vale
                # a pena rodar o probe quando há lacuna nativa conhecida.
                if self.mode == "detect":
                    probe = {
                        "success": None,
                        "skipped_reason": "modo detect: bypass de SSL não executado",
                    }
                elif self.no_java:
                    probe = {
                        "success": None,
                        "skipped_reason": "--no-java: hooks Java necessários ao bypass",
                    }
                elif native_gap:
                    probe_window = max(int(window), 20)
                    probe = self.attempt_bypass(
                        package_name, window=probe_window, interact=True
                    )
                else:
                    probe = {"success": None, "skipped_reason": weak_reason}
                intercepted = list(probe.get("intercepted_hosts") or [])
                tls_host_seen = list(probe.get("tls_host_seen") or [])
                pin_bypassed = list(probe.get("pin_bypassed") or [])
                native_tls = any(
                    "ssl_get_verify_result ->" in str(item).lower()
                    or "x509_verify_cert ->" in str(item).lower()
                    for item in probe.get("bypass_logs") or []
                )
                tls_observed = bool(
                    probe.get("tls_observed")
                    or intercepted
                    or tls_host_seen
                    or native_tls
                )
                blocked = bool(probe.get("blocked"))
                environment_blocked = bool(probe.get("environment_blocked"))
                probe_error = probe.get("error") if not probe.get("success") else None
                if environment_blocked:
                    bypass_successful = None
                    status_hint = "SKIP"
                    reason = (
                        "ambiente/instrumentação: o app encerrou por reação "
                        "anti-Frida durante o probe de SSL; pinning "
                        "inconclusivo"
                    )
                elif blocked:
                    bypass_successful = None
                    status_hint = "SKIP"
                    reason = (
                        "o app bloqueou a auditoria durante o probe de SSL; "
                        "o pinning não foi confirmado"
                    )
                elif tls_observed:
                    bypass_successful = None
                    status_hint = "SKIP"
                    reason = (
                        "tráfego TLS interceptado no probe, mas o pinning não "
                        "foi confirmado no APK"
                    )
                elif probe_error:
                    bypass_successful = None
                    status_hint = "SKIP"
                    reason = f"probe de SSL: {probe_error}"
                elif not native_gap:
                    bypass_successful = None
                    status_hint = "SKIP"
                    reason = weak_reason
                else:
                    bypass_successful = None
                    status_hint = "SKIP"
                    reason = (
                        "bypass de SSL não exercitado: nenhuma requisição TLS "
                        "observada na janela"
                    )
                return {
                    "pinning_detected": False,
                    "pinning_suspected": True,
                    "pinning_type": detection.get("type", "none"),
                    "tls_observed": tls_observed,
                    "tls_host_seen": tls_host_seen,
                    "pin_bypassed": pin_bypassed,
                    "intercepted_hosts": intercepted,
                    "bypass_successful": bypass_successful,
                    "app_signals": list(probe.get("app_signals") or []),
                    "app_signal_observed": bool(probe.get("app_signal_observed")),
                    "coverage_gaps": list(
                        probe.get("coverage_gaps")
                        or _coverage_gaps(probe.get("app_signals") or [])
                    ),
                    "evidence": [],
                    "bypass_details": probe,
                    "bypass_skipped_reason": reason,
                    "status_hint": status_hint,
                    "detection": detection,
                    "static_analysis": static_analysis,
                    "timestamp": _now_iso(),
                }
            return {
                "pinning_detected": False,
                "pinning_type": "none",
                "bypass_successful": None,
                "evidence": [],
                "bypass_details": None,
                "detection": detection,
                "static_analysis": static_analysis,
                "timestamp": _now_iso(),
            }

        bypass_skipped_reason = None
        if self.mode == "detect":
            bypass_skipped_reason = "modo detect: bypass não executado"
        elif self.no_java:
            bypass_skipped_reason = "--no-java: hooks Java necessários ao bypass"

        if bypass_skipped_reason is not None:
            return {
                "pinning_detected": True,
                "pinning_type": detection.get("type", "none"),
                "bypass_successful": None,
                "evidence": detection.get("evidence", []),
                "bypass_details": None,
                "bypass_skipped_reason": bypass_skipped_reason,
                "detection": detection,
                "static_analysis": static_analysis,
                "timestamp": _now_iso(),
            }

        bypass = (
            precomputed_bypass
            if precomputed_bypass is not None
            else self.attempt_bypass(package_name, window=window)
        )
        if precomputed_bypass is not None:
            # Resultados combinados antigos só traziam intercepted_hosts
            # (host genérico). Reaplica a separação local sem descartar o
            # contrato legado de quem não manda logs.
            bypass = dict(bypass)
            legacy_logs = [
                str(item) for item in bypass.get("bypass_logs") or []
            ]
            if "pin_bypassed" not in bypass and legacy_logs:
                legacy_pin_logs = [
                    item for item in legacy_logs
                    if _is_pin_evidence_log(item)
                ]
                legacy_hosts = [
                    str(item) for item in bypass.get("intercepted_hosts") or []
                ]
                legacy_pin_hosts = [
                    host for host in legacy_hosts
                    if any(host in item for item in legacy_pin_logs)
                ]
                bypass["pin_bypassed"] = legacy_pin_hosts
                bypass["tls_host_seen"] = list(legacy_hosts)
                if legacy_pin_hosts:
                    bypass.setdefault("evidence_strength", "pin")
                elif legacy_hosts:
                    bypass["success"] = False
                    bypass.setdefault("evidence_strength", "tls_only")
                else:
                    bypass["success"] = False
                    bypass.setdefault("evidence_strength", "config_only")
        bypass_error = bypass.get("error") if not bypass.get("success") else None
        # A força da evidência separa "o bypass venceu" de "o bypass foi
        # instalado mas nunca exercido". Tráfego TLS genérico (hostname/
        # TrustManager/SSL_get_verify_result) não é vitória: sem um
        # caminho pin-específico, o pinning não chegou a ser testado.
        strength = bypass.get("evidence_strength")
        tls_observed = bool(
            bypass.get("tls_observed")
            or bypass.get("tls_host_seen")
            or bypass.get("intercepted_hosts")
        )
        not_exercised = (
            not bypass.get("success")
            and bypass_error is None
            and strength in ("tls_only", "config_only", "none")
        )
        result = {
            "pinning_detected": True,
            "pinning_type": detection.get("type", "none"),
            "tls_observed": tls_observed,
            "tls_host_seen": list(bypass.get("tls_host_seen") or []),
            "pin_bypassed": list(bypass.get("pin_bypassed") or []),
            "app_signals": list(bypass.get("app_signals") or []),
            "app_signal_observed": bool(bypass.get("app_signal_observed")),
            "coverage_gaps": list(
                bypass.get("coverage_gaps")
                or _coverage_gaps(bypass.get("app_signals") or [])
            ),
            # Sem bypass avaliado o resultado é desconhecido, e não
            # "resistiu ao bypass": o pinning detectado continua valendo.
            "bypass_successful": (
                None
                if (bypass_error or not_exercised)
                else bool(bypass.get("success"))
            ),
            "evidence": detection.get("evidence", []),
            "bypass_details": bypass,
            "detection": detection,
            "static_analysis": static_analysis,
            "timestamp": _now_iso(),
        }
        if bypass.get("environment_blocked"):
            # Morte por anti-Frida/instrumentação não é veredito de pin:
            # o ambiente impediu a medição.
            result["bypass_successful"] = None
            result["environment_blocked"] = True
            result["status_hint"] = "SKIP"
            result["bypass_skipped_reason"] = (
                "ambiente/instrumentação: o app encerrou por reação "
                "anti-Frida durante o bypass de SSL; resultado inconclusivo"
            )
        elif bypass.get("blocked"):
            # O app bloqueou a auditoria: o pinning resistiu. É uma
            # conclusão sobre a proteção, não uma etapa que não rodou.
            result["bypass_successful"] = False
            result["bypass_skipped_reason"] = (
                "o app bloqueou a auditoria: encerrou durante o bypass de SSL"
            )
        elif bypass_error:
            result["bypass_skipped_reason"] = f"bypass: {bypass_error}"
        elif not_exercised:
            if tls_observed:
                result["bypass_skipped_reason"] = (
                    "tráfego TLS genérico observado, mas nenhum caminho "
                    "pin-específico foi exercitado; resultado inconclusivo"
                )
            else:
                result["bypass_skipped_reason"] = (
                    "bypass não exercido: nenhuma requisição TLS observada "
                    "durante a janela"
                )
        return result
