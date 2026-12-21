"""RASPilot — Análise de logcat para correlação de evidências RASP.

O logcat é usado como fonte **independente** de evidência: ele registra
mortes, kills, crashes, exceções de TLS e mensagens de SDKs de segurança
que não passam pelos hooks do Frida. Isso ajuda a distinguir uma reação
real do RASP de um crash causado pela própria instrumentação.

Marca: RASPilot — Piloto Automático de Auditoria RASP para Android.
"""

from __future__ import annotations

import logging
import re

from rasp_vendors import all_tokens
from typing import Dict, List, Optional, Sequence

logger = logging.getLogger("raspilot.logcat")

# Kills causados pela própria ferramenta/usuário (force-stop) não devem
# ser confundidos com reação do RASP.
TOOL_KILL_PATTERNS = (
    re.compile(r"Force stopping .*", re.I),
    re.compile(r"Killing \d+:.*: stop .* due to", re.I),
    re.compile(r"am force-stop", re.I),
)

# Padrões de morte/erro fatal no logcat.
DEATH_PATTERNS = (
    re.compile(r"Fatal signal \d+ \((?P<signal>SIG[A-Z]+)\)", re.I),
    re.compile(r"Process \d+ exited due to signal (?P<signal_nr>\d+)", re.I),
    # A mensagem do ActivityManager não tem os dois-pontos:
    # "Process <pkg> (pid 1234) has died"
    re.compile(r"has died\b", re.I),
    re.compile(r"\bam_proc_died\b", re.I),
    re.compile(r"\bam_kill\b", re.I),
    re.compile(r"\bam_crash\b", re.I),
    re.compile(r"\bKilling \d+:", re.I),
    re.compile(r"\bstart timeout\b", re.I),
    re.compile(r"\bANR in\b", re.I),
    re.compile(r"Application Not Responding", re.I),
    re.compile(r"FATAL EXCEPTION", re.I),
)

# Evidência de segurança com confiança alta.
#
# Só estas linhas podem, sozinhas, sustentar a conclusão de que o app
# reagiu à instrumentação. O critério é objetivo: a linha cita um
# artefato de instrumentação, um sinal de morte rastreado, ou um
# identificador de um SDK de RASP conhecido.
#
# Termos genéricos (root, hook, detected, checksum, emulator) ficam
# fora: eles aparecem em logs comuns de aplicação e transformavam
# qualquer log do app em "o app detectou a instrumentação".
HIGH_CONFIDENCE_PATTERNS = {
    "frida": re.compile(
        r"\b(gum-js-loop|gum-js|linjector|frida-server|re\.frida\.server|"
        r"frida-agent|libfrida|libloader64_v8|libloader32_v7)\b",
        re.I,
    ),
    "hooking": re.compile(
        r"\b(de\.robv\.android\.xposed|lsposed|edxposed|liblspd|"
        r"xposedbridge|xc_methodhook|cydia.?substrate|libsubstrate|"
        r"lsplant|libsandhook|libyahfa|libwhale|libdobby|libshadowhook)\b",
        re.I,
    ),
    "debug": re.compile(
        r"\b(tracerpid:\s*[1-9]|waiting for debugger|"
        r"isdebuggerconnected\(\)\s*==\s*true)\b",
        re.I,
    ),
    "tls": re.compile(
        r"\b(certificatepinner|certificate pinning|certificatepinnerexception|"
        r"sslhandshakeexception|sslpeerunverifiedexception|"
        r"certificateverifyexception|sslpinning|pinning failed|"
        r"pin mismatch|chain validation failed|"
        r"unable to find valid certification path|hostname .* not verified|"
        r"trust anchor|trust manager)\b",
        re.I,
    ),
    # Reação explícita de proxy/VPN. Termos genéricos ("proxy", "vpn")
    # continuam de baixa confiança: aparecem em mensagens de rede comuns.
    "proxy": re.compile(
        r"\b(proxy detected|detected proxy|proxy detection|untrusted proxy|"
        r"proxy is not allowed|proxy not allowed|transparent proxy|"
        r"mitm proxy|network proxy detected)\b",
        re.I,
    ),
    "vpn": re.compile(
        r"\b(vpn detected|detected vpn|vpn detection|"
        r"vpn is not allowed|vpn not allowed|vpn connection detected)\b",
        re.I,
    ),
    # Reação explícita de anti-emulador. "emulator" sozinho segue como
    # contexto de baixa confiança.
    "emulator": re.compile(
        r"\b(emulator detected|detected emulator|detecting emulator|"
        r"emulator build|emulatorbuild|is an emulator|"
        r"virtual environment|virtualenv|"
        r"dexguardemulatordetected|googleemulatordetected|"
        r"emulatorabidetected|emulatorfound|isprobablyanemulator)\b",
        re.I,
    ),
}

# Classes de TLS comuns aparecem em logs de inicialização sem qualquer
# erro ("CertificatePinner inicializado"). Sozinhas não são evidência de
# falha de pinning: exigem contexto de erro/exceção na mesma linha.
TLS_BARE_CLASS_PATTERN = re.compile(
    r"\b(certificatepinner|certificate pinning|sslpinning|trust manager)\b",
    re.I,
)
TLS_ERROR_CONTEXT_PATTERN = re.compile(
    r"\b(exception|error|failed|failure|unable|invalid|mismatch|rejected|"
    r"reject|violation|threw|caught|denied|untrusted)\b",
    re.I,
)

# Evidência de segurança com confiança baixa: contexto, nunca veredito.
#
# São termos que aparecem em logs de aplicação sem qualquer relação com
# instrumentação ("root cause", "lifecycle hook", "checksum mismatch",
# "emulator detected" de um SDK de emulação). Aparecem no relatório como
# contexto, mas não alteram o status de nenhum check.
LOW_CONFIDENCE_PATTERNS = {
    "root": re.compile(
        r"\b(magisk|supersu|superuser|apatch|kernelsu|rootbeer|"
        # "root" solto casa ruído de plataforma: o debug dump do SoLoader
        # ("DirectorySoSource[root = ...]"), o "root view" do React Native
        # e o "root cause" de mensagens de erro. O lookahead exclui esses
        # contextos sem perder "rooted device"/"root detection".
        r"root(?:ed|ing)?(?!\s*(?:=|view\b|cause\b|of\b))|"
        r"/system/(?:x?bin)/su|su binary)\b",
        re.I,
    ),
    "frida": re.compile(r"\b(frida|gadget)\b", re.I),
    "hooking": re.compile(
        r"\b(xposed|substrate|sandhook|yahfa|lsplant|whale|dobby|riru|zygisk|"
        r"hook(?:ing|ed)?|inline hook)\b",
        re.I,
    ),
    "emulator": re.compile(
        r"\b(qemu|goldfish|ranchu|genymotion|ldplayer|bluestacks|nox|"
        r"waydroid|android sdk built for|emulator)\b",
        re.I,
    ),
    "debug": re.compile(
        r"\b(ptrace|tracerpid|debugger|anti[- ]?debug|isdebuggerconnected|"
        r"jdwp|waiting for debugger)\b",
        re.I,
    ),
    "integrity": re.compile(
        r"\b(tamper|integrity|checksum|signature mismatch|"
        r"package.*modified|apk.*modified|rooted device)\b",
        re.I,
    ),
    "security_sdk": re.compile(
        r"\b(security|rasp|anti[- ]?(?:root|frida|hook|debug|emulator)|"
        r"threat|dangerous|blocked|detected)\b",
        re.I,
    ),
}

# Identificadores de SDKs de RASP conhecidos. O log de um SDK costuma
# vir na tag do próprio SDK, sem citar o pacote do app — por isso a
# busca por tag é feita separadamente da exigência de citar o alvo.
#
# A lista vem do catálogo de vendors, para que a detecção de vendor
# tenha uma fonte só.
RASP_VENDOR_TAGS = tuple(
    list({token.lower() for token in all_tokens()})
    + [
        "playintegrity", "play integrity", "appcheck",
        "cloudflare", "turnstile", "nucleus", "apk-protector",
    ]
)

# Tags cujo log pertence à ferramenta de instrumentação do operador
# (framework de hooking instalado no device), e não ao app auditado.
OPERATOR_FRAMEWORK_TAGS = (
    "vector", "lsposed", "edxposed", "xposed", "epic", "yahfa", "sandhook",
    "riru", "zygisk", "corepatch", "lspatch",
)

# Tags do próprio RASPilot: o log do módulo descreve a ferramenta, nunca
# a proteção do app auditado. Sem isso, a linha de ready do módulo — que
# sempre cita o pacote alvo e carrega tokens como "root"/"hook"/"tamper"
# — subia para confiança alta e inflamava o veredito com log da própria
# auditoria.
TOOL_LOG_TAGS = ("raspilotmodule",)

# Categorias de evidência de segurança. A lista é intencionalmente
# conservadora: termos genéricos só contam quando a linha também cita o
# pacote/pid alvo (ver ``_line_matches_target``).
SECURITY_PATTERNS = {
    **{f"low:{k}": v for k, v in LOW_CONFIDENCE_PATTERNS.items()},
    **{f"high:{k}": v for k, v in HIGH_CONFIDENCE_PATTERNS.items()},
}

# Categorias que, isoladamente, indicam que o app reagiu a uma ameaça.
# TLS é tratado separadamente (é sintoma de pinning, não necessariamente
# reação do RASP).
RASP_CATEGORIES = (
    "root", "frida", "hooking", "emulator", "debug", "integrity",
    "proxy", "vpn",
)

# Categorias de confiança alta — as únicas que sustentam um veredito.
HIGH_CONFIDENCE_CATEGORIES = tuple(
    f"high:{name}" for name in HIGH_CONFIDENCE_PATTERNS
)

# Limites para manter o relatório enxuto e serializável.
MAX_EVIDENCE_LINES = 40
MAX_LINE_LEN = 500

# Frames que indicam que a queda do processo foi causada pela
# instrumentação, e não pela proteção do app.
#
# O agente do Frida em si é o caso óbvio. O glue JNI do ART entra
# junto: a liberação de uma referência global JNI é feita por código
# nativo acionado pelo agente, e uma falha ali derruba o app — sem que
# o app tenha reagido a nada.
CRASH_INSTRUMENTATION_MARKERS = (
    "frida-agent",
    "libfrida",
    "frida-gadget",
    "artjniu",
    "artquickgenericjni",
    "frida_agent",
    # Nomes opacos do memfd do agente após o patch de stealth: o
    # backtrace continua apontando para a instrumentação.
    "libloader64_v8",
    "libloader32_v7",
)

# Quantos frames do backtrace são lidos para decidir a origem da falha.
CRASH_ORIGIN_FRAMES_LIMIT = 12


# Verbos que transformam um termo genérico em evidência de reação.
#
# "xposed" sozinho aparece em log de qualquer app que liste frameworks
# conhecidos; "xposed detected" ou "xposed framework found" é o app
# reagindo a uma ameaça. O verbo é o que dá o peso da evidência.
DETECTION_VERB_PATTERN = re.compile(
    r"\b(detect(?:ed|ion)?|detec(?:ção|cao|ou)|found|encontrado|"
    r"identificad[oa]|block(?:ed|ing)?|bloquead[oa]|negad[oa]|"
    r"rejected|recusad[oa]|violation|viola[çc][ãa]o|tamper|"
    r"comprometid[oa]|suspicious|suspeit[oa])\b",
    re.I,
)


def _line_tag(line: str) -> str:
    """Extrai a tag de log da linha (em minúsculas).

    A tag identifica o AUTOR da linha. Operador e ferramenta precisam
    dela para não tratar a reação de um app como contaminação do
    ambiente — e vice-versa.

    Args:
        line: Linha de logcat (normalizada por :func:`_clip`).

    Returns:
        A tag em minúsculas, ou string vazia quando o formato não
        permite extrair (linhas do buffer de events, por exemplo).
    """
    match = _LOGCAT_TAG_PATTERN.match(line or "")
    if match is None:
        return ""
    return match.group(1).lower()


def _is_operator_framework_line(line: str) -> bool:
    """Indica se a linha pertence à tag de um framework de hooking.

    Ferramentas de hooking instaladas no device escrevem no logcat com a
    própria tag. Quando o alvo está no escopo delas, o log resultante
    descreve a ferramenta de instrumentação do operador, não a proteção
    do app auditado. A distinção é pela TAG: um app que reage
    ("detected xposed framework" na tag dele) continua sendo reação —
    casar token no corpo classificava a reação do app como ruído do
    operador.

    Args:
        line: Linha do logcat.

    Returns:
        True se a linha pertence a um framework de hooking do operador.
    """
    tag = _line_tag(line)
    if tag:
        return any(
            tag.startswith(known) for known in OPERATOR_FRAMEWORK_TAGS
        )
    # Formato sem tag reconhecível (events/brief): mantém a busca por
    # token no corpo, como antes.
    low = (line or "").lower()
    for known in OPERATOR_FRAMEWORK_TAGS:
        if re.search(rf"\b{re.escape(known)}\b", low):
            return True
    return False


def _is_tool_log_line(line: str) -> bool:
    """Indica se a linha é log do próprio RASPilot (módulo/ferramenta).

    O módulo de instrumentação escreve no logcat do processo alvo com a
    tag própria. Essas linhas descrevem o que a ferramenta fez — nunca
    uma reação do app — e não podem sustentar evidência de segurança
    em nenhuma confiança.

    Args:
        line: Linha do logcat.

    Returns:
        True se a linha pertence ao log da própria ferramenta.
    """
    tag = _line_tag(line)
    if tag:
        return any(tag.startswith(known) for known in TOOL_LOG_TAGS)
    low = (line or "").lower()
    for known in TOOL_LOG_TAGS:
        if re.search(rf"\b{re.escape(known)}\b", low):
            return True
    return False


def _contains_token(text: str, token: str) -> bool:
    """Indica se ``token`` aparece em ``text`` isolado por fronteiras.

    A busca por substring fazia tokens curtos casarem no meio de palavras
    comuns (``inka`` dentro de ``linkage``), transformando log normal do
    app em evidência de vendor.

    Args:
        text: Texto já em minúsculas.
        token: Token do catálogo, já em minúsculas.

    Returns:
        True se o token aparece como unidade isolada.
    """
    if not token:
        return False
    start = 0
    while True:
        idx = text.find(token, start)
        if idx == -1:
            return False
        before = text[idx - 1] if idx > 0 else ""
        after = text[idx + len(token)] if idx + len(token) < len(text) else ""
        if not (before.isalnum() or after.isalnum()):
            return True
        start = idx + 1


def _vendor_signals(
    lines: List[str],
    package: Optional[str] = None,
    pid: Optional[int] = None,
) -> List[str]:
    """Localiza linhas de log de SDKs de RASP conhecidos.

    O log de um SDK de RASP costuma vir na tag do próprio SDK e não cita
    o pacote do app — a associação é feita pelo pid do processo.

    A linha precisa pertencer ao alvo: sem esse filtro, qualquer linha
    do sistema que mencione o nome de um serviço (uma intent de
    framework, por exemplo) seria contada como reação do app.

    Args:
        lines: Linhas do logcat.
        package: Package name do app alvo.
        pid: PID do processo alvo.

    Returns:
        Linhas que correspondem a um SDK de RASP conhecido.
    """
    found: List[str] = []
    for raw in lines or []:
        line = _clip(raw)
        if not line:
            continue
        if _is_operator_framework_line(line) or _is_tool_log_line(line):
            continue
        if not _line_matches_target(line, package, pid):
            continue
        low = line.lower()
        for vendor in RASP_VENDOR_TAGS:
            if _contains_token(low, vendor):
                if line not in found:
                    found.append(line)
                break
    return found


def _clip(line: str) -> str:
    """Normaliza e limita o tamanho de uma linha de log.

    Args:
        line: Linha bruta do logcat.

    Returns:
        Linha sem espaços nas pontas e truncada em :data:`MAX_LINE_LEN`.
    """
    clean = " ".join((line or "").split())
    return clean[:MAX_LINE_LEN]


# Pid do emissor na linha de logcat. O formato ``-v threadtime`` é
# ``MM-DD HH:MM:SS.mmm PID TID LEVEL TAG: mensagem``.
_LOGCAT_HEADER_PATTERN = re.compile(
    r"^\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d{3}\s+(\d+)\s+\d+\s+[VDIWEF]"
)

# Tag da linha (formato threadtime): o identificador entre o nível e os
# dois-pontos. É a tag que distingue o autor do log — o framework do
# operador e o módulo do RASPilot logam com a PRÓPRIA tag, enquanto o
# app reage com a tag dele (mesmo que o corpo mencione "xposed").
_LOGCAT_TAG_PATTERN = re.compile(
    r"^\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d{3}\s+\d+\s+\d+\s+[VDIWEF]\s+"
    r"([^\s:]{1,23})\s*:"
)

# Formato "brief" do buffer de events: ``I/am_proc_died( 1234): ...``.
_EVENT_BRIEF_PATTERN = re.compile(
    r"^[VDIWEF]/(?:am_|ActivityManager|WindowManager)[^()]*\(\s*(\d+)\):"
)


def _line_log_pid(line: str) -> Optional[int]:
    """Extrai o pid do processo **emissor** da linha de logcat.

    O primeiro número da linha é o pid do processo que emitiu a linha,
    e não um pid citado no corpo da mensagem. Entende tanto o formato
    ``-v threadtime`` (main/crash/events) quanto o ``brief`` do buffer
    de events.

    Args:
        line: Linha de logcat (normalizada por :func:`_clip`).

    Returns:
        Pid emissor, ou ``None`` quando o formato não permite extrair.
    """
    match = _LOGCAT_HEADER_PATTERN.match(line)
    if match:
        return int(match.group(1))
    event = _EVENT_BRIEF_PATTERN.match(line)
    if event:
        return int(event.group(1))
    return None


def _pid_value(pid: object) -> Optional[int]:
    """Normaliza o pid do alvo para inteiro quando possível.

    Tolerante a valores inesperados (ex: mocks de teste): um pid não
    parseável devolve ``None`` e a atribuição volta a usar o pacote.

    Args:
        pid: Valor recebido pela análise (int, str etc.).

    Returns:
        Inteiro correspondente, ou ``None`` se não for convertível.
    """
    if isinstance(pid, int) and not isinstance(pid, bool):
        return pid
    try:
        return int(pid)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        try:
            return int(str(pid))
        except (TypeError, ValueError):
            return None


def _line_matches_target(line: str, package: Optional[str], pid: Optional[int]) -> bool:
    """Verifica se a linha atribuível ao alvo da análise.

    Com ``pid`` conhecido, a menção ao pacote deixa de ser suficiente:
    uma instância **residual** de execução anterior do mesmo app pode
    estar rodando em segundo plano e logando com o mesmo package name —
    e a linha dela não deve virar evidência da fase observada. Quando o
    pid é conhecido:

    - a linha emitida pelo próprio processo alvo conta;
    - a linha emitida por outro processo só conta quando o **corpo**
      cita explicitamente o pid alvo (``am_kill``, tombstone,
      ``Process <pkg> (pid 1234) has died``).

    Args:
        line: Linha do logcat.
        package: Package name do app (opcional).
        pid: PID do processo (opcional).

    Returns:
        True se a linha é atribuível ao alvo.
    """
    if package and package in line:
        target = _pid_value(pid)
        if pid is None or target is None:
            # Sem pid parseável: volta ao critério por pacote.
            return True
        emitter = _line_log_pid(line)
        if emitter is None or emitter == target:
            # Emitida pelo próprio processo alvo (ou formato sem pid de
            # emissor): a menção ao pacote basta.
            return True
        # Emitida por OUTRO processo: só é do alvo se o corpo citar o
        # pid (kill/crash/tombstone do processo observado).
        return re.search(rf"\b{target}\b", line) is not None
    target = _pid_value(pid)
    if target is not None and re.search(rf"\b{target}\b", line):
        return True
    return False


def _extract_signal(line: str) -> Optional[str]:
    """Extrai um nome de sinal de uma linha de morte/crash.

    Args:
        line: Linha do logcat.

    Returns:
        Nome do sinal (ex: ``SIGKILL``) ou ``None``.
    """
    for pattern in DEATH_PATTERNS:
        match = pattern.search(line)
        if not match:
            continue
        named = match.groupdict().get("signal")
        if named:
            return named.upper()
        number = match.groupdict().get("signal_nr")
        if number is not None:
            return {9: "SIGKILL", 6: "SIGABRT", 11: "SIGSEGV"}.get(
                int(number), f"signal {number}"
            )
    if "SIGKILL" in line.upper():
        return "SIGKILL"
    if "SIGSEGV" in line.upper():
        return "SIGSEGV"
    if "SIGABRT" in line.upper():
        return "SIGABRT"
    return None


def _classify_death_kind(signal: Optional[str], lines: Sequence[str]) -> Optional[str]:
    """Classifica a morte em ``crash``, ``kill``, ``anr``, ``exit``.

    Args:
        signal: Sinal extraído (``SIGKILL``, ``SIGSEGV``, ...).
        lines: Linhas de evidência de morte.

    Returns:
        Categoria ou ``None`` se não houver morte.
    """
    blob = " ".join(lines).lower()
    # start timeout é kill do ActivityManager por o app demorar a iniciar
    # (ex: spawn suspenso por muito tempo) — não é reação do RASP.
    if "start timeout" in blob:
        return "start_timeout"
    if "anr in" in blob or "application not responding" in blob:
        return "anr"
    if signal == "SIGKILL":
        return "kill"
    if signal in ("SIGSEGV", "SIGABRT", "SIGBUS", "SIGILL", "SIGFPE"):
        return "crash"
    if "fatal exception" in blob or "am_crash" in blob:
        return "crash"
    if "am_kill" in blob or "killing " in blob or "has died" in blob:
        return "kill"
    if lines:
        return "exit"
    return None


def analyze_logcat(
    lines: Sequence[str],
    package: Optional[str] = None,
    pid: Optional[int] = None,
) -> Dict[str, object]:
    """Analisa linhas de logcat em busca de evidências RASP.

    A análise é dividida em três grupos:

    - **morte**: sinais fatais, kills do ActivityManager, ANR e crashes;
    - **segurança**: categorias (root, frida, hooking, emulador, debug,
      integridade, TLS, SDK de segurança);
    - **TLS**: erros de certificado/pinning, úteis para corroborar a
      detecção de SSL pinning.

    Termos genéricos de segurança só entram quando a linha cita o pacote
    ou o pid alvo, reduzindo falsos positivos de outros apps/serviços.

    Args:
        lines: Linhas do logcat.
        package: Package name do app alvo (opcional).
        pid: PID do processo alvo (opcional).

    Returns:
        Dict com ``available``, ``death``, ``security_signals``,
        ``tls_errors``, ``has_rasp_evidence``, ``summary`` e
        ``suggestions``.
    """
    lines = [ln for ln in (lines or []) if isinstance(ln, str) and ln.strip()]
    death_evidence: List[str] = []
    tool_kill_lines: List[str] = []
    security: List[Dict[str, str]] = []
    tls_errors: List[str] = []
    categories: Dict[str, int] = {}
    high_categories: Dict[str, int] = {}
    target_lines: List[str] = []
    operator_framework_lines: List[str] = []

    for raw in lines:
        line = _clip(raw)
        if not line:
            continue
        matches_target = _line_matches_target(line, package, pid)
        if matches_target:
            target_lines.append(line)

        if any(p.search(line) for p in TOOL_KILL_PATTERNS):
            tool_kill_lines.append(line)
            continue

        signal = _extract_signal(line)
        if signal or any(p.search(line) for p in DEATH_PATTERNS):
            if matches_target or (pid is None and package is None):
                death_evidence.append(line)

        # Frames do backtrace de crash (buffer "crash", tag F DEBUG) não
        # são análise de segurança: citar "frida-agent" no backtrace de
        # um crash é descrever a instrumentação, não o app detectando.
        # Eles servem apenas para classificar a origem da falha.
        if " F DEBUG " in line and re.search(r"#\d+\s+pc\s+", line):
            continue

        is_operator_framework = _is_operator_framework_line(line)
        is_tool_log = _is_tool_log_line(line)
        if is_operator_framework:
            operator_framework_lines.append(line)

        for category, pattern in SECURITY_PATTERNS.items():
            if not pattern.search(line):
                continue
            confidence = "high" if category.startswith("high:") else "low"
            base = category.split(":", 1)[1] if ":" in category else category
            # Nome de classe TLS sem erro/exceção é ruído de startup, não
            # evidência de falha de pinning.
            if (
                base == "tls"
                and TLS_BARE_CLASS_PATTERN.search(line)
                and not TLS_ERROR_CONTEXT_PATTERN.search(line)
            ):
                continue
            # Termo genérico acompanhado de verbo de detecção sobe para
            # confiança alta: "xposed detected" é reação do app, "xposed"
            # sozinho é apenas um nome em um log. O upgrade nunca se
            # aplica ao log da própria ferramenta nem ao framework do
            # operador: "root=bypass ... tamper=off" na linha de ready do
            # módulo continha o verbo "tamper" e promovia o log da
            # auditoria a evidência contra o app.
            if (
                confidence == "low"
                and base not in (
                    "security_sdk", "integrity", "emulator", "debug",
                )
                and not is_operator_framework
                and not is_tool_log
                and DETECTION_VERB_PATTERN.search(line)
            ):
                confidence = "high"
            # Termos genéricos exigem o package na mesma linha (o pid
            # sozinho pode casar com timestamps/endereços). Termos muito
            # específicos (frida/xposed/qemu...) aceitam package ou pid.
            if base in ("security_sdk", "tls") and not (
                package and package in line
            ):
                continue
            if base not in ("security_sdk", "tls") and not matches_target:
                # Ainda assim, aceita linhas de sistema que mencionem o pid.
                if pid is None or not re.search(rf"\b{int(pid)}\b", line):
                    continue
            # Pilha de crash do agente Frida não é, por si só, detecção
            # do RASP: é evidência da instrumentação. Mantém separado
            # para não inflar o veredito; a morte do processo continua
            # contando. Merece a categoria própria apenas quando a
            # linha descreve um crash, e não a simples menção ao
            # artefato.
            lowered_line = line.lower()
            loader_marker = (
                "libloader64_v8" in lowered_line
                or "libloader32_v7" in lowered_line
            )
            agent_crash_context = (
                "runtime.cc" in line
                or re.search(
                    r"frida[-_]agent.*(signal|crash|abort|segv|backtrace)",
                    line, re.I,
                )
                or (
                    loader_marker
                    and re.search(
                        r"(fatal|signal|crash|abort|segv|backtrace|#\d+\s+pc)",
                        line, re.I,
                    )
                )
            )
            if base == "frida" and (
                agent_crash_context or "frida_agent" in lowered_line
            ):
                base = "frida_agent_crash"
                confidence = "low"
            # Log da própria ferramenta (módulo RASPilot) descreve a
            # auditoria, não o app: fica como contexto "tool:*", em
            # confiança baixa, sem nunca sustentar veredito.
            if is_tool_log:
                base = f"tool:{base}"
                confidence = "low"
            # Log de framework de hooking do operador não é evidência de
            # proteção do app auditado: é contaminação do ambiente. Vale
            # para qualquer confiança — uma linha "XposedBridge" de stack
            # do framework casa o padrão alto de hooking e, sem o
            # downgrade, virava reação do app.
            elif is_operator_framework:
                base = f"operator:{base}"
                confidence = "low"
            entry = {"category": base, "confidence": confidence, "line": line}
            if entry not in security:
                security.append(entry)
            categories[base] = categories.get(base, 0) + 1
            if confidence == "high":
                high_categories[base] = high_categories.get(base, 0) + 1
            if base == "tls" and confidence == "high" and line not in tls_errors:
                tls_errors.append(line)

    signal = None
    for line in death_evidence:
        found = _extract_signal(line)
        if found:
            signal = found
            break
    death_kind = _classify_death_kind(signal, death_evidence)
    death_detected = bool(death_evidence)
    instrumentation_kill = death_kind == "start_timeout"

    # Só a evidência de confiança alta sustenta a conclusão de que o app
    # reagiu. Termos genéricos permanecem no relatório como contexto.
    rasp_signals = [
        s for s in security
        if s["category"] in RASP_CATEGORIES and s.get("confidence") == "high"
    ]
    context_signals = [
        s for s in security if s.get("confidence") != "high"
    ]
    vendor_signals = _vendor_signals(lines, package, pid)
    has_rasp_evidence = bool(rasp_signals) or bool(tls_errors) or bool(vendor_signals)
    agent_terminated = bool(categories.get("frida_agent_crash"))
    crash_origin = classify_crash_origin(lines, pid)

    if death_detected:
        detail = f"morte ({death_kind or 'desconhecida'}"
        if signal:
            detail += f", {signal}"
        detail += ")"
    elif rasp_signals or vendor_signals:
        detail = "sinais de segurança sem morte do processo"
    elif tls_errors:
        detail = "erros de TLS/pinning sem morte do processo"
    elif lines:
        detail = "sem sinais relevantes"
    else:
        detail = "logcat indisponível"

    suggestions: List[str] = []
    if instrumentation_kill:
        suggestions.append(
            "app morto por ActivityManager start timeout (spawn suspenso por muito "
            "tempo) — reduzir scripts carregados antes do resume"
        )
    elif death_detected and rasp_signals:
        suggestions.append(
            "morte correlacionada com evidência de segurança — provável reação do RASP"
        )
    elif death_detected and death_kind in ("crash", "anr"):
        suggestions.append(
            "morte sem evidência de segurança — pode ser crash da instrumentação/app"
        )
    if tls_errors:
        suggestions.append(
            "erros de TLS no logcat corroboram SSL pinning; verificar se o bypass interceptou host real"
        )
    if signal == "SIGKILL" and not rasp_signals:
        suggestions.append(
            "SIGKILL sem mensagem de segurança pode ser kill externo (LMK/usuário/OS)"
        )

    result: Dict[str, object] = {
        "available": bool(lines),
        "lines_scanned": len(lines),
        "categories": categories,
        "high_categories": high_categories,
        "death": {
            "detected": death_detected,
            "kind": death_kind,
            "signal": signal,
            "instrumentation_kill": instrumentation_kill,
            "evidence": death_evidence[-MAX_EVIDENCE_LINES:],
        },
        "security_signals": security[-MAX_EVIDENCE_LINES:],
        "context_signals": context_signals[-MAX_EVIDENCE_LINES:],
        "vendor_signals": vendor_signals[-MAX_EVIDENCE_LINES:],
        "tls_errors": tls_errors[-MAX_EVIDENCE_LINES:],
        "target_lines": target_lines[-MAX_EVIDENCE_LINES:],
        "tool_kill_lines": tool_kill_lines[-MAX_EVIDENCE_LINES:],
        "has_rasp_evidence": has_rasp_evidence,
        "agent_terminated": agent_terminated,
        "instrumentation_kill": instrumentation_kill,
        "crash_origin": crash_origin,
        "operator_framework_detected": bool(operator_framework_lines),
        "operator_framework_lines": operator_framework_lines[-MAX_EVIDENCE_LINES:],
        "summary": detail,
        "suggestions": suggestions,
    }
    logger.debug(
        "logcat: linhas=%d morte=%s sinal=%s segurança=%d tls=%d",
        len(lines), death_detected, signal, len(security), len(tls_errors),
    )
    return result


def get_logcat_mark(dm: object) -> Optional[int]:
    """Obtém um marcador de logcat do ``DeviceManager`` com tolerância.

    Args:
        dm: Instância de ``DeviceManager`` (ou fake).

    Returns:
        Índice inteiro do marcador ou ``None`` se indisponível.
    """
    marker = getattr(dm, "logcat_mark", None)
    if not callable(marker):
        return None
    try:
        value = marker()
    except Exception:
        return None
    return value if isinstance(value, int) else None


def analyze_since(
    dm: object,
    mark: Optional[int],
    package: Optional[str] = None,
    pid: Optional[int] = None,
) -> Dict[str, object]:
    """Captura e analisa o logcat desde um marcador.

    Args:
        dm: Instância de ``DeviceManager`` (ou fake).
        mark: Marcador retornado por :func:`get_logcat_mark`.
        package: Package name do app alvo.
        pid: PID do processo alvo.

    Returns:
        Resultado de :func:`analyze_logcat`; ``available=False`` quando o
        dispositivo não expõe a API de logcat.
    """
    getter = getattr(dm, "logcat_since", None)
    if not callable(getter):
        return analyze_logcat([], package=package, pid=pid)
    try:
        lines = getter(mark if mark is not None else 0)
    except Exception:
        logger.debug("Falha ao ler logcat", exc_info=True)
        lines = []
    if not isinstance(lines, list):
        lines = []
    return analyze_logcat(lines, package=package, pid=pid)


def format_detection_signals(
    analysis: Dict[str, object],
    allowed_categories: Sequence[str],
    limit: int = 4,
) -> List[str]:
    """Formata no máximo um sinal de cada categoria para o veredito.

    Evita que um stack trace com dezenas de linhas de ``frida-agent``
    infle ``detection_methods_found``. A evidência completa continua no
    campo ``logcat``.

    Args:
        analysis: Resultado de :func:`analyze_logcat`.
        allowed_categories: Categorias aceitas para aquele check.
        limit: Máximo de entradas retornadas.

    Returns:
        Lista de strings ``logcat_<categoria>: <linha>``.
    """
    allowed = set(allowed_categories)
    seen = set()
    output: List[str] = []
    for item in analysis.get("security_signals", []) or []:
        if not isinstance(item, dict):
            continue
        # Somente evidência de confiança alta sustenta um veredito: termos
        # genéricos (root, hook, detected) aparecem em logs comuns e
        # transformavam qualquer log do app em reação à instrumentação.
        if item.get("confidence") != "high":
            continue
        category = item.get("category", "security")
        if category not in allowed or category in seen:
            continue
        seen.add(category)
        output.append(f"logcat_{category}: {item.get('line', '')}")
        if len(output) >= limit:
            break
    # Sinais de vendor de RASP entram como evidência direta: o log do SDK
    # é a reação do app, mesmo sem citar o pacote na mesma linha.
    for line in analysis.get("vendor_signals", []) or []:
        entry = f"logcat_vendor: {line}"
        if entry not in output:
            output.append(entry)
        if len(output) >= limit:
            break
    return output


def high_categories_for(
    analysis: Dict[str, object],
    allowed_categories: Optional[Sequence[str]] = None,
) -> List[str]:
    """Lista as categorias de confiança alta presentes na análise.

    A lista devolvida usa o nome-base da categoria (``frida``, ``tls``,
    ``proxy``...). ``allowed_categories`` restringe o resultado às
    categorias que o vetor em análise aceita como evidência própria: uma
    falha de TLS ou uma linha anti-Frida não pode sustentar, por
    exemplo, um veredito de proxy/VPN.

    Args:
        analysis: Resultado de :func:`analyze_logcat`.
        allowed_categories: Categorias aceitas pelo vetor (opcional).
            Quando ``None``, todas as categorias de confiança alta valem.

    Returns:
        Lista de nomes-base de categoria, sem repetição.
    """
    names: List[str] = []
    high = analysis.get("high_categories")
    if isinstance(high, dict) and high:
        names = [str(name) for name, count in high.items() if count]
    else:
        # Compatibilidade com análises antigas/dublês que só preenchem
        # o mapa legado ``categories``. As chaves podem vir como
        # ``frida`` ou ``high:frida``.
        categories = analysis.get("categories") or {}
        if isinstance(categories, dict):
            for category in HIGH_CONFIDENCE_CATEGORIES:
                if category in categories:
                    names.append(category.split(":", 1)[-1])
    ordered: List[str] = []
    for name in names:
        base = name.split(":", 1)[-1]
        if base not in ordered:
            ordered.append(base)
    if allowed_categories is not None:
        allowed = {str(item).split(":", 1)[-1] for item in allowed_categories}
        ordered = [name for name in ordered if name in allowed]
    return ordered


def has_high_confidence(
    analysis: Dict[str, object],
    allowed_categories: Optional[Sequence[str]] = None,
) -> bool:
    """Indica se a análise contém categoria de confiança alta aceita.

    A análise atual expõe ``high_categories``. O fallback para
    ``categories`` mantém compatibilidade com análises antigas e com
    dublês de teste que só preenchem o mapa legado.

    Args:
        analysis: Resultado de :func:`analyze_logcat`.
        allowed_categories: Quando informado, só estas categorias-base
            contam (ex: ``("proxy", "vpn")`` para o anti-proxy). Sem o
            filtro, qualquer categoria de confiança alta conta — o
            comportamento histórico usado por :func:`classify_failure`.
    """
    return bool(high_categories_for(analysis, allowed_categories))


def classify_failure(
    analysis: Dict[str, object],
    baseline: Optional[dict] = None,
    allowed_categories: Optional[Sequence[str]] = None,
) -> Dict[str, object]:
    """Classifica uma falha de observação/script usando logcat + baseline.

    O baseline é o que separa "o app reagiu à instrumentação" de "o app
    morre sozinho": um app que sobrevive sem instrumentação e morre com
    ela tem a instrumentação como gatilho — ou seja, **bloqueou a
    auditoria**, que é exatamente o que uma proteção eficaz faz.

    Args:
        analysis: Resultado de :func:`analyze_logcat`.
        baseline: Resultado de ``DeviceManager.run_app_baseline`` (opcional).

    Returns:
        Dict com ``kind`` (``start_timeout``, ``baseline_death``,
        ``rasp_reaction``, ``instrumentation_crash``, ``unknown``),
        ``is_rasp``, ``is_instrumentation`` e ``summary``.
    """
    matched_category = has_high_confidence(
        analysis, allowed_categories=allowed_categories
    )
    # Vendor signals continuam válidos para o vetor quando o chamador não
    # restringiu categorias; com filtro, só a categoria do vetor sustenta
    # a atribuição (evita creditar morte anti-root ao pinning de SSL).
    rasp = matched_category or (
        allowed_categories is None and bool(analysis.get("vendor_signals"))
    )
    category_ok = matched_category if allowed_categories is not None else True
    death = analysis.get("death") or {}
    baseline_available = bool(baseline and baseline.get("available"))
    baseline_died = bool(
        baseline_available and baseline.get("alive_at_end") is False
    )
    baseline_healthy = bool(
        baseline_available and baseline.get("alive_at_end") is True
    )

    if analysis.get("instrumentation_kill") or death.get("kind") == "start_timeout":
        kind = "start_timeout"
    elif baseline_died:
        kind = "baseline_death"
    elif analysis.get("agent_terminated"):
        kind = "rasp_agent_terminated"
    elif rasp:
        kind = "rasp_reaction"
    elif death.get("detected") and death.get("kind") == "kill":
        # SIGKILL externo/auto-kill só é reação do alvo com baseline
        # saudável e categoria compatível; sem isso é morte não atribuída.
        if baseline_healthy and category_ok:
            kind = "rasp_reaction"
        else:
            kind = "unknown_death"
    elif death.get("detected") and death.get("kind") in ("crash", "anr"):
        # O app sobreviveu sem instrumentação e morreu com ela: a
        # instrumentação foi o gatilho da morte. Para a auditoria isso
        # significa que o app bloqueou a auditoria — a proteção funcionou
        # e o veredito é "protegido".
        #
        # A ressalva é quando o backtrace aponta a instrumentação como
        # autora da queda (o agente do Frida, ou o glue JNI do ART que
        # ele aciona): aí a morte é da ferramenta, não do app, e o
        # veredito fica inconclusivo. Origem "unknown" — backtrace não
        # capturado — tem o mesmo problema: sem atribuição positiva não
        # há como distinguir reação do app de crash causado pela
        # própria instrumentação, e o honesto também é inconclusivo.
        origin = str(analysis.get("crash_origin") or "unknown")
        if baseline_healthy and origin == "app" and category_ok:
            kind = "rasp_reaction"
        else:
            kind = "instrumentation_crash"
    elif death.get("detected") and analysis.get("operator_framework_detected"):
        # Morte sem categoria RASP própria, mas com o framework de
        # hooking do módulo (Xposed/Vector/LSPosed) presente no logcat:
        # provável anti-hook/anti-root detectando o próprio framework
        # de instrumentação, não o vetor sob teste.
        kind = "operator_framework_death"
    elif death.get("detected"):
        kind = "unknown_death"
    else:
        kind = "unknown"

    return {
        "kind": kind,
        "is_rasp": kind in ("rasp_reaction", "rasp_agent_terminated"),
        "is_instrumentation": kind in (
            "start_timeout", "baseline_death", "instrumentation_crash",
            "operator_framework_death",
        ),
        "summary": str(analysis.get("summary", "")),
    }


def classify_crash_origin(
    lines: Sequence[str], pid: Optional[int] = None
) -> str:
    """Distingue "o app se protegeu" de "a instrumentação derrubou o app".

    O backtrace do crash nativo chega pelo buffer de crash do logcat.
    Uma falha dentro do agente do Frida — ou no glue JNI do ART que o
    agente aciona — é da **ferramenta**, não da proteção do app: nesses
    casos o veredito precisa ser inconclusivo, porque o app não
    demonstrou nenhuma reação.

    Args:
        lines: Linhas de logcat (buffer principal + buffer de crash).
        pid: PID do processo morto, quando conhecido.

    Returns:
        ``"instrumentation"``, ``"app"`` ou ``"unknown"``.
    """
    if not lines:
        return "unknown"

    target = str(pid) if pid is not None else None
    frames: List[str] = []
    in_target_block = target is None
    for raw in lines:
        line = _clip(raw)
        if not line:
            continue
        if " F DEBUG " in line and "pid:" in line:
            # Cabeçalho de um bloco de crash: "pid: 1234, tid: 567 ...".
            in_target_block = target is None or re.search(
                rf"\bpid:\s*{re.escape(target)}\b", line
            ) is not None
            if in_target_block:
                frames = []
            continue
        if not in_target_block:
            continue
        if " F DEBUG " in line and re.search(r"#\d+\s+pc\s+", line):
            frames.append(line)
            if len(frames) >= CRASH_ORIGIN_FRAMES_LIMIT:
                break

    if not frames:
        return "unknown"

    for frame in frames:
        lowered = frame.lower()
        if any(marker in lowered for marker in CRASH_INSTRUMENTATION_MARKERS):
            return "instrumentation"
    return "app"


def format_evidence(analysis: Dict[str, object], limit: int = 8) -> List[str]:
    """Formata as principais evidências de logcat para listas do relatório.

    Args:
        analysis: Resultado de :func:`analyze_logcat`.
        limit: Máximo de linhas retornadas.

    Returns:
        Lista de strings legíveis.
    """
    output: List[str] = []
    death = analysis.get("death") or {}
    if isinstance(death, dict) and death.get("detected"):
        signal = death.get("signal")
        kind = death.get("kind")
        output.append(f"logcat_death: {kind or 'morte'}" + (f" ({signal})" if signal else ""))
        for line in (death.get("evidence") or [])[:limit]:
            output.append(f"logcat: {line}")
    for item in (analysis.get("security_signals") or [])[:limit]:
        if isinstance(item, dict):
            output.append(f"logcat_{item.get('category', 'security')}: {item.get('line', '')}")
    for line in (analysis.get("tls_errors") or [])[:limit]:
        output.append(f"logcat_tls: {line}")
    return output[:limit]
