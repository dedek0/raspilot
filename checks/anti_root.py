"""RASPilot — Verificação Anti-Root.

Investiga o dispositivo alvo por múltiplos vetores independentes de
detecção de root (binários ``su``, Magisk, propriedades de build,
apps gerenciadores de root, sistema montado ``rw``, busybox) e
consolida um veredito único com nível de confiança e evidências.

Marca: RASPilot — Piloto Automático de Auditoria RASP para Android.
"""

from __future__ import annotations

import logging
import os
import re
import time
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Dict, List, Optional

from checks.static import vector_view
from checks.stealth import load_stealth, unload_stealth
from device_manager import frida_port_replacements
from instrumentation import ModuleConfig
from logcat_analyzer import analyze_logcat, analyze_since, classify_failure
from script_loader import load_script_file, safe_detach, safe_unload

if TYPE_CHECKING:  # evita import circular em tempo de importação
    from device_manager import DeviceManager

logger = logging.getLogger("raspilot.checks.anti_root")

# Intervalo de polling da observação dinâmica (exposto para testes).
ROOT_OBSERVATION_POLL_INTERVAL = 1.0

# A bridge Java do app pode demorar a subir depois do resume; o script de
# root precisa de mais folga que os hooks nativos.
ROOT_SCRIPT_TIMEOUT = 20.0

SCRIPTS_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"
)
ROOT_DETECTION_SCRIPT = os.path.join(SCRIPTS_DIR, "root_detection.js")
ROOT_BYPASS_SCRIPT = os.path.join(SCRIPTS_DIR, "anti_root_bypass.js")

# Caminhos clássicos onde o binário `su` costuma existir.
SU_PATHS = [
    "/system/bin/su",
    "/system/xbin/su",
    "/sbin/su",
    "/vendor/bin/su",
    "/data/local/su",
    "/data/local/bin/su",
    "/data/local/xbin/su",
]

# Variantes de `su` que aparecem em Magisk/KernelSU/APatch recentes. A
# lista canônica acima é mantida separada para não quebrar consumidores
# que dependem dos 7 paths históricos.
EXTRA_SU_PATHS = [
    "/debug_ramdisk/su",
]

# Packages de apps gerenciadores de root conhecidos.
ROOT_APP_PACKAGES = [
    "com.topjohnwu.magisk",
    "eu.chainfire.supersu",
    "com.koushikdutta.superuser",
    "com.noshufou.android.su",
    "com.thirdparty.superuser",
    "com.yellowes.su",
    "com.kingroot.kinguser",
    "com.kingo.root",
    "com.smedialink.oneclickroot",
    "com.zhiqupk.root.global",
    "me.bmax.apatch",
    "me.weishu.kernelsu",
    "com.rifsxd.ksunext",
]

ALT_ROOT_SOLUTION_MARKERS = [
    ("ls /data/adb/ap 2>/dev/null", "/data/adb/ap (APatch)"),
    ("which apd 2>/dev/null", "which apd"),
    ("ls /data/adb/ksu 2>/dev/null", "/data/adb/ksu (KernelSU)"),
    ("which ksud 2>/dev/null", "which ksud"),
    ("ls /data/adb/ksud 2>/dev/null", "/data/adb/ksud"),
]

# Sondas agrupadas por solução: uma invocação de shell cobre diretório e
# binário característicos, reduzindo idas ao device sem perder a
# atribuição da evidência (cada grupo tem um rótulo próprio).
ALT_ROOT_SOLUTION_GROUPS = [
    ("APatch", [
        ("ls /data/adb/ap 2>/dev/null", "/data/adb/ap (APatch)"),
        ("ls /data/adb/ap/bin/apd 2>/dev/null", "/data/adb/ap/bin/apd (APatch)"),
        ("which apd 2>/dev/null", "which apd (APatch)"),
    ]),
    ("KernelSU", [
        ("ls /data/adb/ksu 2>/dev/null", "/data/adb/ksu (KernelSU)"),
        ("ls /data/adb/ksu/bin/ksud 2>/dev/null", "/data/adb/ksu/bin/ksud (KernelSU)"),
        ("ls /data/adb/ksud 2>/dev/null", "/data/adb/ksud"),
        ("which ksud 2>/dev/null", "which ksud (KernelSU)"),
    ]),
    ("Magisk modules", [
        ("ls /data/adb/modules 2>/dev/null", "/data/adb/modules (módulos)"),
    ]),
]

# Linhas de /proc/1/mountinfo que denunciam overlay/magic mount de um
# gerenciador de root. Um overlay comum (sem caminho de módulo) não conta.
MOUNT_ROOT_MARKERS = (
    "magisk",
    "/data/adb",
    "kernelsu",
    "ksu",
    "apatch",
)

# Paths de busybox comuns em ROMs rooteadas.
BUSYBOX_PATHS = [
    "/system/bin/busybox",
    "/system/xbin/busybox",
    "/sbin/busybox",
    "/vendor/bin/busybox",
]

# Consultas que são contexto de build, não detecção de root.
CONTEXTUAL_ROOT_PROPS = {
    "ro.debuggable",
    "ro.secure",
    "service.adb.root",
    "ro.build.tags",
    "ro.boot.verifiedbootstate",
    "ro.boot.flash.locked",
}

# Marcadores de evidência forte de root (paths, gerenciadores, /data/adb).
STRONG_ROOT_MARKERS = (
    "/su",
    "su binary",
    "which su",
    "magisk",
    "superuser",
    "supersu",
    "apatch",
    "kernelsu",
    "ksud",
    "/data/adb",
    "/proc/1/mountinfo",
    "debug_ramdisk",
    "daemonsu",
    "rootbeer",
)

# Marcadores contextuais: aparecem em ROMs de desenvolvimento e em
# relatórios de build, mas não provam root sozinhos.
CONTEXTUAL_ROOT_MARKERS = (
    "busybox",
    "ro.debuggable",
    "ro.secure",
    "service.adb.root",
    "ro.build.tags",
    "test-keys",
    "rootcloak",
)


def classify_app_root_query(entry: str) -> str:
    """Classifica uma consulta de root feita pelo app.

    Args:
        entry: Método e detalhe, ex: ``"File.exists: /system/xbin/su"``.

    Returns:
        ``"strong"`` (path/gerenciador de root), ``"context"``
        (busybox/ro.debuggable/ro.secure) ou ``"weak"`` (leitura de
        build genérica, incluindo ``ro.build.type``).
    """
    text = str(entry or "")
    lower = text.lower()
    method, _, detail = text.partition(":")
    method_lower = method.strip().lower()
    detail_lower = detail.strip().lower()

    if method_lower.startswith("systemproperties.get") or "system_property_get" in method_lower:
        # Qualquer getprop que não seja uma prop contextual é leitura de
        # build genérica: não é detecção de root.
        if detail_lower in CONTEXTUAL_ROOT_PROPS:
            return "context"
        return "weak"
    if any(marker in lower for marker in STRONG_ROOT_MARKERS):
        return "strong"
    if any(marker in lower for marker in CONTEXTUAL_ROOT_MARKERS):
        return "context"
    if "rw_system" in lower or "montado rw" in lower or "writable system" in lower:
        return "strong"
    return "weak"


def is_install_time_root_event(entry: str) -> bool:
    """Indica se o evento é instalação de hook, não consulta do app."""
    method = str(entry or "").split(":", 1)[0].strip().lower()
    if method.startswith("build."):
        # Build.* é neutralizado na instalação do hook do módulo e não
        # representa uma consulta do app.
        return True
    return method in ("build", "install", "hooks", "hook") or "install" in method


def split_root_queries(entries: List[str]) -> tuple:
    """Separa consultas fortes, contextuais e fracas.

    Returns:
        Tupla ``(fortes, contextuais, fracas)`` sem repetição.
    """
    strong: List[str] = []
    context: List[str] = []
    weak: List[str] = []
    for raw in entries or []:
        entry = str(raw or "").strip()
        if not entry:
            continue
        bucket = classify_app_root_query(entry)
        target = (
            strong if bucket == "strong"
            else context if bucket == "context"
            else weak
        )
        if entry not in target:
            target.append(entry)
    return strong, context, weak


def _probe_error(res: dict) -> Optional[str]:
    """Distingue falha de shell de resposta negativa de uma sonda.

    ``grep``/``which`` sem match e ``ls`` de path inexistente devolvem
    rc 1/2 sem stderr: isso é resposta válida ("não encontrado"), não
    device inacessível. Timeout/SIGKILL vêm com rc negativo e stderr.
    """
    if res.get("ok"):
        return None
    rc = res.get("rc")
    stderr = str(res.get("stderr") or "").strip()
    if not stderr and rc in (1, 2):
        return None
    return stderr or f"rc={rc}"


def _now_iso() -> str:
    """Retorna o timestamp atual em ISO8601 (UTC).

    Returns:
        Ex: ``'2026-10-14T18:00:00+00:00'``.
    """
    return datetime.now(timezone.utc).isoformat()


class AntiRootCheck:
    """Executa verificações de detecção de root no dispositivo alvo.

    Cada sub-check é independente e **nunca** lança exceção: falhas de
    comando/timeout viram ``{'detected': False, 'error': str}``, para que
    um vetor com problema não derrube os demais.
    """

    def __init__(
        self,
        dm: "DeviceManager",
        mode: str = "bypass",
        no_java: bool = False,
        xposed: Optional[object] = None,
    ) -> None:
        """Inicializa o check com o gerenciador de dispositivo.

        Args:
            dm: Instância conectada de ``DeviceManager``.
            mode: ``detect``, ``bypass`` ou ``stealth``. ``detect`` mede
                a detecção de root do app sem tentar o bypass.
            no_java: Se True, a observação Java via Frida é pulada.
            xposed: Gerenciador do módulo de instrumentação (opcional).
                Quando disponível, a observação/bypass de root usa o
                módulo antes de partir para o Frida.
        """
        self.dm = dm
        self.mode = mode
        self.no_java = bool(no_java)
        self.xposed = xposed

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------
    def _shell(self, command: str, timeout: int = 20) -> dict:
        """Executa um comando shell e retorna a resposta estruturada.

        Args:
            command: Comando shell do dispositivo.
            timeout: Timeout em segundos.

        Returns:
            Dict ``{'ok', 'rc', 'stdout', 'stderr'}``.
        """
        return self.dm.run_shell(command, timeout=timeout)

    def _shell_root(self, command: str, timeout: int = 20) -> dict:
        """Executa um comando shell elevando para root quando ``su`` existe.

        Diretórios como ``/data/adb/ap`` (APatch), ``/data/adb/magisk`` e
        ``/sbin/.magisk`` são ``drwx------ root`` e negam leitura ao
        usuário ``shell`` — sem elevação esses vetores dão falso-negativo
        mesmo em dispositivos rooteados.

        Args:
            command: Comando shell do dispositivo.
            timeout: Timeout em segundos.

        Returns:
            Dict ``{'ok', 'rc', 'stdout', 'stderr'}``.
        """
        runner = getattr(self.dm, "run_shell_root", None)
        if callable(runner):
            return runner(command, timeout=timeout)
        # Fake/legado sem suporte: cai no shell comum.
        return self.dm.run_shell(command, timeout=timeout)

    def _getprop(self, prop: str) -> str:
        """Lê uma propriedade Android.

        Args:
            prop: Nome da propriedade.

        Returns:
            Valor limpo ou string vazia.
        """
        res = self._shell(f"getprop {prop}", timeout=10)
        return res["stdout"].strip() if res["ok"] else ""

    # ------------------------------------------------------------------
    # Vetores de detecção
    # ------------------------------------------------------------------
    def check_su_binaries(self) -> dict:
        """Verifica a existência dos binários ``su`` em paths conhecidos.

        Inclui variantes recentes (``/debug_ramdisk/su``) além dos 7
        paths canônicos. Todas as sondas vão em uma única invocação de
        shell.

        Returns:
            Dict com ``detected`` (bool), ``evidence`` (lista de paths
            encontrados) e ``details`` (str legível). Em falha de shell:
            ``detected=False`` e ``error`` preenchido.
        """
        found: List[str] = []
        errors: List[str] = []
        paths = SU_PATHS + EXTRA_SU_PATHS
        # Uma única invocação cobre todos os paths, mantendo cada sonda
        # como comando independente para que uma falha pontual não
        # derrube as demais.
        command = "; ".join(
            f"ls -l {path} 2>/dev/null" for path in paths
        ) + "; true"
        res = self._shell(command, timeout=15)
        error = _probe_error(res)
        if error:
            return {
                "detected": False,
                "evidence": [],
                "details": "Não foi possível sondar os binários su",
                "error": error,
            }
        output = res["stdout"] or ""
        for path in paths:
            if path in output:
                found.append(path)
        if res["stderr"]:
            errors.append(res["stderr"])

        detected = bool(found)
        details = (
            f"Binário(s) su encontrado(s): {', '.join(found)}"
            if detected
            else "Nenhum binário su encontrado nos paths verificados"
        )
        result = {"detected": detected, "evidence": found, "details": details}
        if errors and not detected:
            result["error"] = "; ".join(errors)
        logger.debug("check_su_binaries: detected=%s evidence=%s", detected, found)
        return result

    def check_magisk(self) -> dict:
        """Detecta a presença do Magisk (package, dirs e binário).

        Tenta quatro vetores: package listado via ``pm``, diretório
        ``/data/adb/magisk``, ``/sbin/.magisk`` e ``which magisk``.

        Returns:
            Dict com ``detected``, ``evidence`` (lista) e ``details``.
        """
        evidence: List[str] = []
        errors: List[str] = []
        succeeded = 0

        def probe(command: str, timeout: int = 20, root: bool = False) -> dict:
            nonlocal succeeded
            res = (
                self._shell_root(command, timeout=timeout)
                if root else self._shell(command, timeout=timeout)
            )
            error = _probe_error(res)
            if error:
                errors.append(error)
            else:
                succeeded += 1
            return res

        # 1) Package Magisk instalado como app.
        res = probe("pm list packages 2>/dev/null | grep -i magisk")
        if res["ok"] and "magisk" in res["stdout"].lower():
            for line in res["stdout"].splitlines():
                pkg = line.replace("package:", "").strip()
                if pkg:
                    evidence.append(f"package: {pkg}")

        # 2) Diretório de dados do Magisk (requer root para listar).
        res = probe("ls /data/adb/magisk 2>/dev/null", root=True)
        if res["ok"] and res["stdout"]:
            evidence.append("/data/adb/magisk (dir)")

        # 3) Overlay em /sbin/.magisk.
        res = probe("ls /sbin/.magisk 2>/dev/null", root=True)
        if res["ok"] and res["stdout"]:
            evidence.append("/sbin/.magisk")

        # 4) Binário magisk no PATH.
        res = probe("which magisk 2>/dev/null")
        if res["ok"] and "magisk" in res["stdout"]:
            evidence.append(f"which magisk -> {res['stdout'].strip()}")

        detected = bool(evidence)
        result = {
            "detected": detected,
            "evidence": evidence,
            "details": (
                f"Evidências Magisk: {'; '.join(evidence)}"
                if detected
                else "Nenhuma evidência do Magisk"
            ),
        }
        if not detected and succeeded == 0:
            result["error"] = "; ".join(errors) or "nenhuma sonda do Magisk executou"
        logger.debug("check_magisk: detected=%s", detected)
        return result

    def check_root_props(self) -> dict:
        """Analisa propriedades de build indicativas de root/debug.

        Lê ``ro.debuggable``, ``ro.secure``, ``service.adb.root``,
        ``ro.boot.verifiedbootstate`` e ``ro.boot.flash.locked``.
        Considera ``detected=True`` se ``ro.debuggable=1`` ou ``ro.secure=0``.

        Returns:
            Dict com ``detected``, ``evidence`` e ``details``.
        """
        prop_names = (
            "ro.debuggable",
            "ro.secure",
            "service.adb.root",
            "ro.boot.verifiedbootstate",
            "ro.boot.flash.locked",
        )
        props = {name: "" for name in prop_names}
        evidence: List[str] = []
        errors: List[str] = []
        succeeded = 0
        for prop in prop_names:
            res = self._shell(f"getprop {prop}", timeout=10)
            error = _probe_error(res)
            if not error:
                succeeded += 1
                props[prop] = (res["stdout"] or "").strip()
            else:
                errors.append(f"{prop}: {error}")
        detected = False

        if props["ro.debuggable"] == "1":
            evidence.append("ro.debuggable=1 (contexto de build de desenvolvimento)")
        if props["ro.secure"] == "0":
            evidence.append("ro.secure=0 (contexto; não conclui root sozinho)")
        if props["service.adb.root"] == "1":
            evidence.append("service.adb.root=1 (adb em modo root)")
        if props["ro.boot.verifiedbootstate"] in ("orange", "red"):
            evidence.append(
                f"ro.boot.verifiedbootstate={props['ro.boot.verifiedbootstate']} "
                "(bootloader destravado/verificação desativada)"
            )
        if props["ro.boot.flash.locked"] == "0":
            evidence.append("ro.boot.flash.locked=0 (bootloader destravado)")

        result = {
            "detected": detected,
            "contextual": True,
            "evidence": evidence,
            "props": props,
            "details": (
                f"Contexto de build (não conclusivo): {'; '.join(evidence)}"
                if evidence
                else "Propriedades de build indicam ambiente seguro"
            ),
        }
        if succeeded == 0:
            result["error"] = "; ".join(errors) or "nenhuma leitura de prop executou"
        logger.debug("check_root_props: detected=%s", detected)
        return result

    def check_dangerous_apps(self) -> dict:
        """Detecta apps gerenciadores de root instalados.

        Compara a lista de packages do dispositivo com
        ``ROOT_APP_PACKAGES``. A consulta ``pm list packages -u`` inclui
        gerenciadores desabilitados/ocultos, que a listagem padrão
        omite.

        Returns:
            Dict com ``detected``, ``evidence`` (packages encontrados)
            e ``details``.
        """
        res = self._shell("pm list packages 2>/dev/null")
        hidden = self._shell("pm list packages -u 2>/dev/null")
        if not res["ok"] and not hidden["ok"]:
            stderr = res["stderr"] or hidden["stderr"]
            return {
                "detected": False,
                "evidence": [],
                "details": "Não foi possível listar packages",
                "error": stderr or f"rc={res['rc']}",
            }

        lines: List[str] = []
        if res["ok"]:
            lines.extend(res["stdout"].splitlines())
        if hidden["ok"]:
            lines.extend(hidden["stdout"].splitlines())
        installed = {
            line.replace("package:", "").strip()
            for line in lines
            if line.strip()
        }
        found = [pkg for pkg in ROOT_APP_PACKAGES if pkg in installed]
        detected = bool(found)
        result = {
            "detected": detected,
            "evidence": found,
            "details": (
                f"Apps de root instalados: {', '.join(found)}"
                if detected
                else "Nenhum app gerenciador de root conhecido instalado"
            ),
        }
        logger.debug("check_dangerous_apps: detected=%s evidence=%s", detected, found)
        return result

    @staticmethod
    def _mount_anomaly_lines(output: str) -> List[str]:
        """Extrai linhas de ``/proc/1/mountinfo`` com overlay/magic mount.

        Um overlay legítimo (sem caminho de módulo de root) não é
        evidência. A linha precisa combinar ``overlay``/``magic`` com um
        marcador de gerenciador de root (Magisk, KernelSU, APatch,
        ``/data/adb``).
        """
        found: List[str] = []
        for raw in str(output or "").splitlines():
            line = raw.strip()
            if not line:
                continue
            lower = line.lower()
            has_overlay = "overlay" in lower
            has_magic = "magic" in lower and "mount" in lower
            has_root_marker = any(
                marker in lower for marker in MOUNT_ROOT_MARKERS
            )
            if (has_magic or (has_overlay and has_root_marker)):
                found.append(line)
        return found

    def _mount_anomalies(self) -> dict:
        """Sonda ``/proc/1/mountinfo`` (resultado memorizado por instância)."""
        cached = getattr(self, "_mount_anomalies_cache", None)
        if isinstance(cached, dict):
            return cached

        res = self._shell("cat /proc/1/mountinfo 2>/dev/null", timeout=10)
        error = _probe_error(res)
        if error:
            result = {
                "detected": False,
                "evidence": [],
                "details": "Não foi possível ler /proc/1/mountinfo",
                "error": error,
            }
        else:
            lines = self._mount_anomaly_lines(res["stdout"] or "")
            result = {
                "detected": bool(lines),
                "evidence": lines,
                "details": (
                    f"overlay/magic mount de root: {'; '.join(lines[:3])}"
                    if lines
                    else "Nenhum overlay/magic mount de root em /proc/1/mountinfo"
                ),
            }
        self._mount_anomalies_cache = result
        return result

    def check_mount_anomalies(self) -> dict:
        """Detecta overlay/magic mount de gerenciadores de root."""
        result = dict(self._mount_anomalies())
        logger.debug("check_mount_anomalies: detected=%s", result["detected"])
        return result

    def check_rw_system(self) -> dict:
        """Verifica ``/system`` rw e overlays/magic mounts de root.

        O vetor de mount cobre tanto ``/system`` gravável quanto
        indicadores de overlay/magic mount em ``/proc/1/mountinfo``.

        Returns:
            Dict com ``detected``, ``evidence`` e ``details``.
        """
        res = self._shell("mount 2>/dev/null | grep ' /system '")
        error = _probe_error(res)
        anomalies = self._mount_anomalies()
        anomaly_error = anomalies.get("error")
        if error and anomaly_error:
            return {
                "detected": False,
                "evidence": [],
                "details": "Não foi possível ler a tabela de montagem",
                "error": error,
            }

        evidence: List[str] = []
        is_rw = False
        if not error and res["stdout"]:
            line = res["stdout"].splitlines()[0]
            # Toybox pode imprimir "rw,..." ou o formato "(rw,...)".
            is_rw = re.search(r"(?:^|[\s(])rw(?:[,)\s]|$)", line) is not None
            if is_rw:
                evidence.append(line)

        evidence.extend(anomalies.get("evidence") or [])
        detected = bool(evidence)
        if detected:
            details = f"Montagem suspeita: {'; '.join(evidence[:3])}"
        elif not error:
            details = "/system montado ro e sem overlay/magic mount de root"
        else:
            details = anomalies.get("details") or (
                "/system não listado como rw no output de mount"
            )
        result = {
            "detected": detected,
            "evidence": evidence,
            "details": details,
            "mount_anomalies": anomalies,
        }
        logger.debug("check_rw_system: detected=%s", detected)
        return result

    def check_busybox(self) -> dict:
        """Detecta busybox instalado (indicativo de ROM customizada).

        Procura via ``which busybox`` e nos paths comuns.

        Returns:
            Dict com ``detected``, ``evidence`` e ``details``.
        """
        evidence: List[str] = []
        commands = ["which busybox 2>/dev/null"] + [
            f"ls {path} 2>/dev/null" for path in BUSYBOX_PATHS
        ]
        res = self._shell("; ".join(commands) + "; true", timeout=15)
        error = _probe_error(res)
        if error:
            return {
                "detected": False,
                "evidence": [],
                "details": "Não foi possível sondar o busybox",
                "error": error,
            }
        output = res["stdout"] or ""
        if "busybox" in output:
            evidence.append(output.strip().splitlines()[0])
        for path in BUSYBOX_PATHS:
            if path in output and path not in evidence:
                evidence.append(path)

        detected = bool(evidence)
        result = {
            "detected": detected,
            "evidence": evidence,
            "details": (
                f"Busybox encontrado: {'; '.join(evidence)}"
                if detected
                else "Busybox não encontrado"
            ),
        }
        logger.debug("check_busybox: detected=%s", detected)
        return result

    def check_alt_root_solutions(self) -> dict:
        """Detecta soluções de root modernas (APatch, KernelSU e módulos).

        Procura diretórios, binários e módulos característicos de cada
        solução. As sondas são agrupadas por solução e elevadas via
        ``su`` quando disponível, pois ``/data/adb`` é acessível apenas
        por root.

        Returns:
            Dict com ``detected``, ``evidence`` e ``details``.
        """
        evidence: List[str] = []
        errors: List[str] = []
        succeeded = 0
        for group_label, probes in ALT_ROOT_SOLUTION_GROUPS:
            command = "; ".join(item[0] for item in probes) + "; true"
            res = self._shell_root(command, timeout=15)
            error = _probe_error(res)
            if error:
                errors.append(f"{group_label}: {error}")
                continue
            succeeded += 1
            output = (res["stdout"] or "").strip()
            if not output:
                continue
            if group_label == "Magisk modules":
                lines = [line.strip() for line in output.splitlines() if line.strip()]
                detail = (
                    f"/data/adb/modules (módulos: {', '.join(lines[:5])})"
                    if lines else "/data/adb/modules (módulos)"
                )
                if detail not in evidence:
                    evidence.append(detail)
                continue

            # Um grupo com saída já prova a solução; o rótulo específico
            # do diretório/binário presente mantém a evidência acionável.
            lower_output = output.lower()
            matched = []
            for command, label in probes:
                parts = command.split()
                path = parts[1] if len(parts) > 1 else ""
                token = path.rstrip("/").rsplit("/", 1)[-1].lower()
                if len(token) >= 3 and token in lower_output and label not in matched:
                    matched.append(label)
            if not matched:
                matched = [probes[0][1]] if probes else [group_label]
            for label in matched:
                if label not in evidence:
                    evidence.append(label)

        detected = bool(evidence)
        result = {
            "detected": detected,
            "evidence": evidence,
            "details": (
                f"APatch/KernelSU/módulos detectado(s): {'; '.join(evidence)}"
                if detected
                else "Nenhuma evidência de APatch, KernelSU ou módulos em /data/adb"
            ),
        }
        if not detected and succeeded == 0:
            result["error"] = "; ".join(errors) or "nenhuma sonda APatch/KernelSU executou"
        logger.debug("check_alt_root_solutions: detected=%s", detected)
        return result

    # ------------------------------------------------------------------
    # Detecção e bypass no app
    # ------------------------------------------------------------------
    def _script_replacements(self, java_only: bool = False) -> Dict[str, str]:
        """Placeholders comuns aos scripts de root."""
        return {
            **frida_port_replacements(self.dm),
            "__RASPILOT_JAVA_ONLY__": "true" if java_only else "false",
            "__RASPILOT_PACKAGE_NAME__": (
                getattr(self.dm, "last_spawn_package", None) or ""
            ),
        }

    # ------------------------------------------------------------------
    # Observação via módulo (Xposed/LSPosed)
    # ------------------------------------------------------------------
    def _module_available(self) -> bool:
        """Informa se o módulo pode ser usado neste dispositivo."""
        if self.xposed is None:
            return False
        try:
            return bool(self.xposed.detect().get("available"))
        except Exception:
            return False

    def _module_observation(self, package_name: str, window: int = 12) -> dict:
        """Observa checagens de root com o módulo, sem Frida."""
        manager = self.xposed
        if manager is None:
            return {
                "detected": False,
                "detection_methods_found": [],
                "error": "módulo indisponível",
                "source": "module",
            }
        config = ModuleConfig(
            hook="off",
            root="observe",
            emulator="off",
            target=package_name,
            label="root-observe",
        )
        phase = manager.run_phase(config, window=window, interact=True)
        run = phase.get("run") or {}
        observed_raw = list(dict.fromkeys(
            f"{item.get('method')}: {item.get('detail')}".strip(": ")
            for item in run.get("observed", [])
        ))
        strong, context, weak = split_root_queries(observed_raw)
        result = {
            "detected": bool(strong),
            "detection_methods_found": strong,
            "strong_signals": strong,
            "context_signals": context,
            "weak_signals": weak,
            "app_alive_at_end": run.get("app_alive_at_end"),
            "module_ready": bool(run.get("module_ready")),
            "effective_config": run.get("effective_config", {}),
            "details": (
                f"módulo observou checagens fortes de root: {'; '.join(strong[:4])}"
                if strong
                else (
                    f"módulo observou apenas contexto de build: "
                    f"{'; '.join((context + weak)[:4])}"
                    if (context or weak)
                    else "módulo não observou checagens de root"
                )
            ),
            "source": "module",
            "error": phase.get("error") or run.get("error"),
        }
        return result

    def _attempt_module_bypass(self, package_name: str, window: int = 12) -> dict:
        """Tenta neutralizar a detecção de root com o módulo."""
        manager = self.xposed
        if manager is None:
            return {
                "success": None,
                "method": "module",
                "skipped_reason": "módulo indisponível",
                "app_alive_at_end": None,
                "neutralized": [],
                "bypass_logs": [],
                "timestamp": _now_iso(),
            }
        observation = self._module_observation(package_name, window=window)
        logs = [f"[observe] {item}" for item in observation.get("detection_methods_found") or []]
        config = ModuleConfig(
            hook="off",
            root="bypass",
            emulator="off",
            target=package_name,
            label="root-bypass",
        )
        phase = manager.run_phase(config, window=window, interact=True)
        run = phase.get("run") or {}
        observed_raw = list(dict.fromkeys(
            f"{item.get('method')}: {item.get('detail')}".strip(": ")
            for item in run.get("observed", [])
        ))
        neutralized_raw = list(dict.fromkeys(
            f"{item.get('method')}: {item.get('detail')}".strip(": ")
            for item in run.get("neutralized", [])
        ))
        observed_strong, _observed_context, _observed_weak = split_root_queries(
            list(dict.fromkeys(
                observed_raw
                + list(observation.get("detection_methods_found") or [])
            ))
        )
        observed_methods = {
            item.split(":", 1)[0].strip() for item in observed_strong
        }
        # O evento de neutralização pode trazer só o resultado ("-> false")
        # sem o path. Se o método corresponde a uma consulta forte já
        # observada, a correlação vale.
        neutralized_strong = []
        for item in neutralized_raw:
            if is_install_time_root_event(item):
                continue
            method = item.split(":", 1)[0].strip()
            if (
                classify_app_root_query(item) == "strong"
                or method in observed_methods
            ):
                neutralized_strong.append(item)
        # Correlação: só conta a neutralização de um método que o app
        # realmente consultou. O evento "Build" do módulo acontece na
        # instalação do hook e não é consulta do app.
        correlated = [
            item for item in neutralized_strong
            if item.split(":", 1)[0].strip() in observed_methods
        ]
        logs.extend(f"[bypass] {item}" for item in neutralized_raw)

        logcat = analyze_logcat(
            run.get("lines", []), package=package_name, pid=run.get("pid")
        )
        baseline = getattr(self.dm, "baseline", None)
        baseline = baseline if isinstance(baseline, dict) else None
        failure: dict = {}
        death_classification = None
        alive_raw = run.get("app_alive_at_end")
        app_alive = None if alive_raw is None else bool(alive_raw)
        if app_alive is False:
            try:
                failure = classify_failure(logcat, baseline)
                death_classification = str(failure.get("kind") or "unknown")
            except Exception:
                logger.debug("Falha ao classificar morte no módulo", exc_info=True)

        inconclusive = False
        if app_alive is False:
            if not correlated:
                success = None
                inconclusive = True
                reason = (
                    "app encerrou sem checagem forte de root neutralizada; "
                    "a morte não é atribuível à proteção de root"
                )
            elif death_classification in ("rasp_reaction", "rasp_agent_terminated"):
                success = False
                reason = "app encerrou durante o bypass: a proteção resistiu"
            else:
                success = None
                inconclusive = True
                reason = (
                    "app encerrou sem classificação atribuível ao RASP "
                    f"({death_classification or 'causa desconhecida'}); "
                    "resultado inconclusivo"
                )
        elif correlated:
            success = True
            reason = (
                "checagens fortes de root neutralizadas e correlacionadas "
                f"com consultas do app: {len(correlated)}"
            )
        elif neutralized_strong:
            success = None
            reason = (
                "módulo neutralizou eventos, mas sem correlação com uma "
                "consulta forte observada do app"
            )
        elif observed_strong:
            success = None
            reason = "módulo observou checagens fortes, mas não as neutralizou"
        else:
            success = None
            reason = "módulo não exercitou checagens de root"
        result = {
            "success": success,
            "inconclusive": inconclusive,
            "method": "module",
            "app_alive_at_end": app_alive,
            "neutralized": correlated,
            "neutralized_all": neutralized_raw,
            "observed_checks": observed_strong,
            "bypass_logs": logs,
            "phases": [{"phase": "observe", "ok": not observation.get("error")}],
            "death_classification": death_classification,
            "classification": failure,
            "logcat": logcat,
            "details": reason,
            "timestamp": _now_iso(),
        }
        if success is None:
            result["skipped_reason"] = reason
        error = phase.get("error") or run.get("error")
        if error:
            result["error"] = str(error)
        return result

    @staticmethod
    def _exercise_message(message: str) -> bool:
        """Distingue instalação de hook de checagem realmente exercitada."""
        text = str(message or "")
        lower = text.lower()
        if "->" in text or "ioexception" in lower:
            return True
        if "rootbeer." in lower and ("false" in lower or "true" in lower):
            return True
        return False

    def _detect_app_root(self, package_name: str, window: int = 12) -> dict:
        """Observa chamadas de detecção de root feitas pelo app."""
        found: List[str] = []
        strong_queries: List[str] = []
        context_queries: List[str] = []
        weak_queries: List[str] = []
        errors: List[str] = []
        loaded: List[object] = []
        stealth_loaded: List[tuple] = []
        session = None
        pid: Optional[int] = None
        resumed = False
        logcat_mark = None
        try:
            marker = getattr(self.dm, "logcat_mark", None)
            if callable(marker):
                logcat_mark = marker()

            def on_message(message, data):  # noqa: ANN001 - assinatura frida
                if message.get("type") != "send":
                    return
                payload = message.get("payload", {})
                ptype = payload.get("type")
                method = str(payload.get("method") or "")
                detail = str(payload.get("detail") or "")
                if ptype == "root-detection":
                    entry = f"{method}: {detail}"
                    if entry not in found:
                        found.append(entry)
                    bucket = classify_app_root_query(entry)
                    target = (
                        strong_queries if bucket == "strong"
                        else context_queries if bucket == "context"
                        else weak_queries
                    )
                    if entry not in target:
                        target.append(entry)
                elif ptype in ("root-detection-error", "raspilot-script-error"):
                    text = str(payload.get("message") or "")
                    if text:
                        errors.append(text)

            session = self.dm.spawn_app(package_name, resume=False)
            pid = getattr(self.dm, "last_spawn_pid", None)
            if pid is None:
                pid = self.dm.get_app_pid(package_name)

            # A observação de root usa Frida; sem a evasão nativa o app
            # pode reagir à instrumentação antes de executar a checagem.
            try:
                stealth_loaded = load_stealth(
                    session,
                    on_message=on_message,
                    replacements=self._script_replacements(),
                    include_proc_filter=True,
                    load_native_frida=True,
                )
            except Exception:
                logger.debug("Stealth indisponível no anti-root", exc_info=True)

            native_script = load_script_file(
                session,
                ROOT_DETECTION_SCRIPT,
                on_message=on_message,
                replacements=self._script_replacements(java_only=False),
                with_java_bridge=False,
                name="raspilot-root-detect-native",
                load_timeout=ROOT_SCRIPT_TIMEOUT,
            )
            loaded.append(native_script)
            self.dm.resume_app()
            resumed = True

            if not self.no_java:
                wait = getattr(self.dm, "wait_for_app_ready", None)
                if callable(wait):
                    try:
                        wait(package_name, pid=pid)
                    except Exception:
                        logger.debug("wait_for_app_ready falhou no anti-root", exc_info=True)
                try:
                    java_script = load_script_file(
                        session,
                        ROOT_DETECTION_SCRIPT,
                        on_message=on_message,
                        replacements=self._script_replacements(java_only=True),
                        with_java_bridge=True,
                        name="raspilot-root-detect-java",
                        load_timeout=ROOT_SCRIPT_TIMEOUT,
                    )
                    loaded.append(java_script)
                except Exception as exc:
                    errors.append(f"camada Java: {exc}")
                    logger.warning("Observação Java de root não carregou", exc_info=True)

            for _ in range(max(1, int(window))):
                time.sleep(ROOT_OBSERVATION_POLL_INTERVAL)
                # None = estado desconhecido: continua observando.
                if pid is not None and self.dm.is_app_alive(pid) is False:
                    break
            app_alive = None
            if pid is not None:
                try:
                    app_alive = self.dm.is_app_alive(pid)
                except Exception:
                    app_alive = None
        except Exception as exc:
            errors.append(str(exc))
            app_alive = None
            logger.warning("Observação de root do app falhou", exc_info=True)
        finally:
            if not resumed:
                try:
                    self.dm.resume_app()
                except Exception:
                    logger.debug("Falha ao retomar após observação de root", exc_info=True)
            for script in loaded:
                safe_unload(script)
            unload_stealth(stealth_loaded)
            safe_detach(session)

        logcat = {}
        if logcat_mark is not None:
            try:
                logcat = analyze_since(self.dm, logcat_mark, package_name, pid)
            except Exception:
                logger.debug("Falha ao correlacionar logcat no anti-root", exc_info=True)

        baseline = getattr(self.dm, "baseline", None)
        baseline = baseline if isinstance(baseline, dict) else None
        death_classification = None
        failure = {}
        if app_alive is False:
            try:
                failure = classify_failure(logcat, baseline)
                death_classification = str(failure.get("kind") or "unknown")
            except Exception:
                logger.debug("Falha ao classificar morte no anti-root", exc_info=True)

        detected = bool(strong_queries)
        details = (
            f"App executou checagens fortes de root: {'; '.join(strong_queries[:4])}"
            if detected
            else (
                f"App leu contexto de build, sem checagem de root: "
                f"{'; '.join((context_queries + weak_queries)[:4])}"
                if (context_queries or weak_queries)
                else "Nenhuma checagem de root observada no app"
            )
        )
        observation_status = "ok"
        if app_alive is False and not detected:
            observation_status = "inconclusive"
            errors.append(
                "app encerrou durante a observação de root sem checagem "
                f"atribuível ao vetor ({death_classification or 'causa desconhecida'})"
            )
        result = {
            "detected": detected,
            "detection_methods_found": strong_queries,
            "strong_signals": strong_queries,
            "context_signals": context_queries,
            "weak_signals": weak_queries,
            "app_alive_at_end": app_alive,
            "observation_status": observation_status,
            "death_classification": death_classification,
            "classification": failure,
            "logcat": logcat,
            "details": details,
            "timestamp": _now_iso(),
        }
        if errors:
            result["error"] = "; ".join(errors)
        return result

    def _attempt_bypass(self, package_name: str, window: int = 12) -> dict:
        """Executa ``anti_root_bypass.js`` e mede a reação do app."""
        if self.mode == "detect":
            return {
                "success": None,
                "method": "frida",
                "skipped_reason": "modo detect: bypass de root não executado",
                "app_alive_at_end": None,
                "neutralized": [],
                "bypass_logs": [],
                "timestamp": _now_iso(),
            }

        bypass_logs: List[str] = []
        errors: List[str] = []
        stealth_loaded: List[tuple] = []
        loaded_scripts: List[object] = []
        session = None
        pid: Optional[int] = None
        resumed = False
        logcat_mark = None
        try:
            marker = getattr(self.dm, "logcat_mark", None)
            if callable(marker):
                logcat_mark = marker()

            def on_message(message, data):  # noqa: ANN001 - assinatura frida
                if message.get("type") != "send":
                    return
                payload = message.get("payload", {})
                text = str(payload.get("message") or "")
                if payload.get("type") == "raspilot-bypass" and text:
                    if text not in bypass_logs:
                        bypass_logs.append(text)
                elif payload.get("type") in (
                    "raspilot-script-error", "raspilot-java-unavailable",
                ):
                    if text:
                        errors.append(text)

            session = self.dm.spawn_app(package_name, resume=False)
            pid = getattr(self.dm, "last_spawn_pid", None)
            if pid is None:
                pid = self.dm.get_app_pid(package_name)
            try:
                stealth_loaded = load_stealth(
                    session,
                    on_message=on_message,
                    replacements=self._script_replacements(),
                    include_proc_filter=True,
                    load_native_frida=True,
                )
            except Exception:
                logger.debug("Stealth indisponível no bypass de root", exc_info=True)

            # Camada nativa antes do resume: cobre checagens que rodam
            # cedo e não dependem da bridge Java.
            try:
                native_script = load_script_file(
                    session,
                    ROOT_BYPASS_SCRIPT,
                    on_message=on_message,
                    replacements=self._script_replacements(java_only=False),
                    with_java_bridge=False,
                    name="raspilot-root-bypass-native",
                    load_timeout=5.0,
                )
                loaded_scripts.append(native_script)
            except Exception as exc:
                errors.append(f"camada nativa: {exc}")
                logger.debug("Bypass nativo de root indisponível", exc_info=True)

            self.dm.resume_app()
            resumed = True

            # Camada Java depois do resume: cobre RootBeer e APIs Java.
            try:
                java_script = load_script_file(
                    session,
                    ROOT_BYPASS_SCRIPT,
                    on_message=on_message,
                    replacements=self._script_replacements(java_only=True),
                    name="raspilot-root-bypass-java",
                    load_timeout=ROOT_SCRIPT_TIMEOUT,
                )
                loaded_scripts.append(java_script)
            except Exception as exc:
                errors.append(f"camada Java: {exc}")
                logger.warning("Bypass Java de root indisponível", exc_info=True)

            for _ in range(max(1, int(window))):
                time.sleep(ROOT_OBSERVATION_POLL_INTERVAL)
                # None = estado desconhecido: continua observando.
                if pid is not None and self.dm.is_app_alive(pid) is False:
                    break
            app_alive = None
            if pid is not None:
                try:
                    app_alive = self.dm.is_app_alive(pid)
                except Exception:
                    app_alive = None
        except Exception as exc:
            errors.append(str(exc))
            app_alive = None
            logger.warning("Bypass de root falhou", exc_info=True)
        finally:
            if not resumed:
                try:
                    self.dm.resume_app()
                except Exception:
                    logger.debug("Falha ao retomar após bypass de root", exc_info=True)
            for script in loaded_scripts:
                safe_unload(script)
            unload_stealth(stealth_loaded)
            safe_detach(session)

        logcat = {}
        if logcat_mark is not None:
            try:
                logcat = analyze_since(self.dm, logcat_mark, package_name, pid)
            except Exception:
                logger.debug("Falha ao correlacionar logcat no bypass de root", exc_info=True)

        baseline = getattr(self.dm, "baseline", None)
        baseline = baseline if isinstance(baseline, dict) else None
        failure: dict = {}
        death_classification = None
        if app_alive is False:
            try:
                failure = classify_failure(logcat, baseline)
                death_classification = str(failure.get("kind") or "unknown")
            except Exception:
                logger.debug("Falha ao classificar morte no bypass de root", exc_info=True)

        exercised = [
            item for item in bypass_logs
            if self._exercise_message(item)
            and not is_install_time_root_event(item)
            and classify_app_root_query(item) == "strong"
        ]
        inconclusive = False
        if app_alive is False:
            if not exercised:
                success = None
                inconclusive = True
                reason = (
                    "app encerrou durante o bypass sem checagem forte de root "
                    "exercitada; a morte não é atribuível à proteção de root"
                )
            elif death_classification in ("rasp_reaction", "rasp_agent_terminated"):
                success = False
                reason = "app encerrou durante o bypass: a proteção de root resistiu à evasão"
            else:
                success = None
                inconclusive = True
                reason = (
                    "app encerrou durante o bypass sem classificação "
                    f"atribuível ao RASP ({death_classification or 'causa desconhecida'}); "
                    "resultado inconclusivo"
                )
        elif exercised:
            success = True
            reason = f"checagens de root exercitadas/neutralizadas: {len(exercised)}"
        elif errors:
            success = None
            reason = f"bypass de root: {'; '.join(errors)}"
        else:
            success = None
            reason = "bypass não exercitado: nenhuma checagem de root observada"

        result = {
            "success": success,
            "inconclusive": inconclusive,
            "method": "frida",
            "app_alive_at_end": app_alive,
            "neutralized": exercised,
            "bypass_logs": bypass_logs,
            "exercised": bool(exercised),
            "death_classification": death_classification,
            "classification": failure,
            "logcat": logcat,
            "details": reason,
            "timestamp": _now_iso(),
        }
        if success is None:
            result["skipped_reason"] = reason
        if errors:
            result["error"] = "; ".join(errors)
        return result

    # ------------------------------------------------------------------
    # Consolidação
    # ------------------------------------------------------------------
    def run_all(
        self,
        static_profile: Optional[dict] = None,
        package_name: Optional[str] = None,
        window: int = 12,
    ) -> dict:
        """Executa vetores de dispositivo, detecção no app e bypass.

        Consolidação: ``is_rooted=True`` se **qualquer** vetor positivo
        (exceto evidências "informativas" como bootloader). Confiança:
        ``high`` (>= 2 vetores), ``medium`` (1), ``low`` (0).

        O perfil estático e a detecção dinâmica respondem se o app tem
        código de detecção de root. O bypass mede se essa proteção resiste.
        ``is_rooted`` continua medindo o dispositivo — são dimensões
        diferentes e aparecem separadas no relatório.

        Args:
            static_profile: Perfil estático do APK (opcional).
            package_name: Package name do alvo (habilita a fase no app).
            window: Janela de observação da detecção/bypass no app.

        Returns:
            Dict com ``is_rooted``, ``confidence``, ``checks``,
            ``app_root_detection``, ``app_detection``,
            ``protection_detected``, ``bypass_successful`` e
            ``timestamp``.
        """
        checks = {
            "su_binaries": self.check_su_binaries(),
            "magisk": self.check_magisk(),
            "root_props": self.check_root_props(),
            "dangerous_apps": self.check_dangerous_apps(),
            "rw_system": self.check_rw_system(),
            "busybox": self.check_busybox(),
            "alt_root_solutions": self.check_alt_root_solutions(),
        }

        # Qualquer vetor positivo indica root; confiança vem da quantidade.
        positive = [name for name, res in checks.items() if res.get("detected")]

        # Um vetor só é conclusivo se a coleta nele realmente funcionou.
        # Sem essa contagem, um device inacessível produziria zero vetores
        # positivos e o veredito seria "ambiente limpo" — a conclusao
        # oposta do que a ausencia de dados permite afirmar.
        evaluated = [
            name for name, res in checks.items() if not res.get("error")
        ]
        failed = [name for name, res in checks.items() if res.get("error")]

        is_rooted = bool(positive)
        if len(positive) >= 2:
            confidence = "high"
        elif len(positive) == 1:
            confidence = "medium"
        elif evaluated:
            confidence = "low"
        else:
            confidence = "none"

        static_view = vector_view(static_profile, "root")
        static_present = bool(
            static_view
            and static_view.get("effective", static_view.get("present"))
        )
        app_root_detection = None
        app_detection = None
        module_detection = None
        protection_detected = None
        bypass_details = None
        bypass_successful = None
        bypass_method = None
        bypass_skipped_reason = None
        status_hint = None
        verdict_reason = None

        if static_view is not None:
            app_root_detection = dict(static_view)
            app_root_detection["static_detected"] = static_present
            app_root_detection["details"] = (
                "o APK referencia APIs/paths de detecção de root"
            )

        # A fase no app só roda quando há um perfil do APK: sem ele, o
        # pipeline não tem como distinguir "sem proteção" de "APK não
        # analisado", e um spawn extra só adicionaria ruído.
        if static_view is not None and package_name:
            # O módulo cobre checagens Java cedo (antes da bridge Frida).
            # Se ele não observar nada, a fase Frida tenta o lado nativo.
            if self._module_available():
                module_detection = self._module_observation(
                    package_name, window=window
                )
            if module_detection and module_detection.get("detected"):
                app_detection = module_detection
            else:
                app_detection = self._detect_app_root(package_name, window=window)
            dynamic_detected = bool(app_detection.get("detected")) or bool(
                (module_detection or {}).get("detected")
            )
            protection_detected = static_present or dynamic_detected
            if app_root_detection is None:
                app_root_detection = {
                    "present": False,
                    "confidence": None,
                    "static_detected": False,
                }
            app_root_detection["dynamic"] = app_detection
            app_root_detection["module"] = module_detection
            app_root_detection["dynamic_detected"] = dynamic_detected
            app_root_detection["detected"] = protection_detected
            app_root_detection["details"] = app_detection.get("details") or (
                "detecção de root no APK e no runtime"
            )

            if self.mode == "detect":
                bypass_skipped_reason = "modo detect: bypass de root não executado"
            elif protection_detected:
                if self._module_available():
                    bypass_details = self._attempt_module_bypass(
                        package_name, window=window
                    )
                else:
                    bypass_details = self._attempt_bypass(
                        package_name, window=window
                    )
                bypass_method = str(bypass_details.get("method") or "frida")
                if bypass_details.get("success") is None:
                    bypass_skipped_reason = str(
                        bypass_details.get("skipped_reason")
                        or bypass_details.get("error")
                        or "bypass de root inconclusivo"
                    )
                else:
                    bypass_successful = bool(bypass_details.get("success"))
            else:
                bypass_skipped_reason = "nenhuma detecção de root identificada no app"

            if bypass_successful is True:
                status_hint = "FALHOU"
                verdict_reason = "bypass de root venceu: proteção contornada"
            elif bypass_successful is False:
                status_hint = "OK"
                verdict_reason = "proteção de root resistiu à evasão"
            elif protection_detected:
                status_hint = "SKIP"
                verdict_reason = (
                    bypass_skipped_reason or "bypass de root não avaliado"
                )
            elif static_view is not None and protection_detected is False:
                status_hint = "N/A"
                verdict_reason = (
                    bypass_skipped_reason
                    or "nenhuma detecção de root identificada no app"
                )
        elif static_view is not None:
            protection_detected = static_present
            if not protection_detected:
                bypass_skipped_reason = (
                    "nenhuma detecção de root identificada no app"
                )
                status_hint = "N/A"
                verdict_reason = bypass_skipped_reason

        result = {
            "is_rooted": is_rooted,
            "confidence": confidence,
            "positive_vectors": positive,
            "evaluated_vectors": evaluated,
            "failed_vectors": failed,
            "checks": checks,
            "app_root_detection": app_root_detection,
            "app_detection": app_detection,
            "module_detection": module_detection,
            "protection_detected": protection_detected,
            "bypass_successful": bypass_successful,
            "bypass_method": bypass_method,
            "bypass_details": bypass_details,
            "bypass_skipped_reason": bypass_skipped_reason,
            "status_hint": status_hint,
            "verdict_reason": verdict_reason,
            "timestamp": _now_iso(),
        }
        if static_view is not None:
            result["static_analysis"] = {
                "engine": static_view.get("engine"),
                "version": static_view.get("version"),
                "vector": "root",
                "present": static_present,
                "confidence": static_view.get("confidence"),
                "owners": static_view.get("owners") or {},
                "app_evidence": bool(static_view.get("app_evidence")),
                "coverage": static_view.get("coverage"),
            }
        else:
            result["static_analysis"] = None
        if not evaluated:
            result["error"] = (
                "nenhum vetor anti-root pôde ser avaliado: "
                f"falhas em {', '.join(failed) or 'todos os vetores'}"
            )
        logger.info(
            "Anti-Root: is_rooted=%s confidence=%s vetores=%s app_root=%s bypass=%s",
            is_rooted, confidence, positive, protection_detected, bypass_successful,
        )
        return result
