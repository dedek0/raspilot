"""RASPilot — Bootstrap nativo de stealth antes do resume.

Carrega, sem a bridge Java e antes do app executar, os hooks nativos que
escondem os artefatos da instrumentação:

- ``proc_filter.js``: maps, TracerPid, portas, threads/comm, readlink,
  ptrace e syscalls diretas para arquivos de ``/proc``.
- ``anti_frida_bypass.js`` (somente camada nativa): strings, paths,
  portas, threads e ``File.exists``/exec via camada nativa.

A bridge Java é carregada depois do resume, reduzindo o risco de
``start timeout`` e dando ao app menos tempo para reagir à injeção.

Marca: RASPilot — Piloto Automático de Auditoria RASP para Android.
"""

from __future__ import annotations

import json
import logging
import os
from typing import Callable, Dict, List, Optional, Tuple

from script_loader import load_script_file, safe_unload

logger = logging.getLogger("raspilot.checks.stealth")

SCRIPTS_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"
)
PROC_FILTER_SCRIPT = os.path.join(SCRIPTS_DIR, "proc_filter.js")
ANTI_FRIDA_BYPASS_SCRIPT = os.path.join(SCRIPTS_DIR, "anti_frida_bypass.js")


class StealthLoadResult(list):
    """Lista de scripts carregados, com as camadas que falharam.

    O retorno continua sendo uma lista de ``(caminho, script)`` para os
    chamadores existentes. ``missing`` e ``errors`` tornam explícita uma
    falha de camada: antes, um script de stealth que não carregava era
    apenas omitido da lista, e o chamador tratava "nenhuma camada" como
    "stealth carregado".
    """

    def __init__(self, loaded=None, missing=None, errors=None):
        super().__init__(loaded or [])
        self.missing: List[str] = list(missing or [])
        self.errors: Dict[str, str] = dict(errors or {})

    @property
    def ok(self) -> bool:
        """True quando todas as camadas solicitadas carregaram."""
        return not self.missing


def load_stealth(
    session: object,
    on_message: Optional[Callable] = None,
    replacements: Optional[Dict[str, str]] = None,
    include_proc_filter: bool = True,
    load_native_frida: bool = True,
    load_timeout: float = 5.0,
    java_only: bool = False,
    with_java_bridge: bool = False,
) -> StealthLoadResult:
    """Instala o bootstrap de stealth na sessão.

    Por padrão deve ser chamado antes de ``resume``: usa
    ``with_java_bridge=False`` e ``__RASPILOT_JAVA_ONLY__=false`` para
    instalar somente a camada nativa. A fase Java de um bypass (depois do
    resume) pode reutilizar esta função com ``java_only=True`` e
    ``with_java_bridge=True``.

    Args:
        session: Sessão Frida ativa.
        on_message: Callback de mensagens dos scripts.
        replacements: Placeholders (porta real etc.).
        include_proc_filter: Se False, não carrega o filtro de ``/proc``.
        load_native_frida: Se False, não carrega a evasão anti-Frida
            nativa. Desligar mantém a reação do app visível, que é o
            comportamento desejado no modo de observação pura.
        load_timeout: Timeout por script.
        java_only: Marca os scripts para instalar apenas a camada Java.
            Só faz sentido junto com ``with_java_bridge=True`` após o
            resume.
        with_java_bridge: Se True, prepende a bridge Java (fase Java).

    Returns:
        :class:`StealthLoadResult` (lista de tuplas ``(caminho, script)``)
        com ``missing``/``errors`` preenchidos quando uma camada
        solicitada não carregou.
    """
    loaded: List[Tuple[str, object]] = []
    missing: List[str] = []
    errors: Dict[str, str] = {}
    scripts: List[tuple] = []
    if include_proc_filter:
        scripts.append((PROC_FILTER_SCRIPT, "raspilot-stealth-proc"))
    if load_native_frida:
        scripts.append((ANTI_FRIDA_BYPASS_SCRIPT, "raspilot-stealth-frida"))

    for path, name in scripts:
        reps = dict(replacements or {})
        reps["__RASPILOT_JAVA_ONLY__"] = "true" if java_only else "false"
        # A camada nativa compara tokens em caminhos de /proc. O package do
        # próprio alvo precisa ser removido dessa comparação, senão um nome
        # contendo "frida"/"gadget" faria o app esconder o próprio path.
        package = str(reps.get("__RASPILOT_PACKAGE_NAME__") or "")
        reps["__RASPILOT_PACKAGE_QUOTED__"] = json.dumps(package)
        try:
            script = load_script_file(
                session,
                path,
                on_message=on_message,
                replacements=reps,
                with_java_bridge=with_java_bridge,
                name=name,
                load_timeout=load_timeout,
            )
            loaded.append((path, script))
        except Exception as exc:
            missing.append(os.path.basename(path))
            errors[os.path.basename(path)] = str(exc)
            logger.error(
                "Camada de stealth %s não carregou: %s", name, exc, exc_info=True
            )

    result = StealthLoadResult(loaded, missing=missing, errors=errors)
    logger.debug(
        "Bootstrap stealth carregado: %s (faltando: %s)",
        [os.path.basename(path) for path, _ in loaded],
        missing,
    )
    return result


def unload_stealth(loaded: List[Tuple[str, object]]) -> None:
    """Descarrega scripts de stealth com tolerância a sessão encerrada."""
    for _, script in loaded or []:
        safe_unload(script)
