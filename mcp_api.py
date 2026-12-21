"""RASPilot — contrato das ferramentas session-aware (pré-MCP).

Este módulo **não** fala MCP. Ele é a fronteira que o servidor MCP vai
adaptar: valida entradas, aplica timeout/cancelamento, traduz exceções
para códigos estáveis e devolve dicionários serializáveis.

Regras do contrato:

* toda ferramenta de auditoria opera sobre ``session_id``; ``device_id``
  só aparece na criação da sessão;
* ``iniciar_avaliacao`` retorna imediatamente com ``status="running"``
  e o cliente acompanha ``status``/``aguardar``;
* ``status`` nunca executa checks: lê ``session.json`` e os artefatos;
* toda ferramenta aceita ``timeout`` (segundos) quando pode bloquear;
* o repack é destrutivo e exige duas chamadas: uma sem confirmação
  devolve o token; a outra apresenta o token e executa;
* erros têm ``code`` estável (``session_not_found``, ``session_busy``,
  ``timeout``, ``confirmation_required`` etc.).

O endpoint HTTP (se um dia existir) deve usar o mesmo contrato.
"""

from __future__ import annotations

import contextlib
import json
import os
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional

from checks.static.engine import AscUnavailableError, require_asc
from service import KNOWN_CHECKS, RaspilotService, RunCancelled, RunConfig
from validation import validate_package_name
from sessions import (
    ERROR_CODES,
    SessionBusy,
    SessionConfirmationError,
    SessionError,
    SessionNotFound,
    SessionState,
    SessionStore,
    SessionTimeout,
)

DEFAULT_TIMEOUT = 30.0
MAX_TIMEOUT = 6 * 3600.0
MIN_POLL = 0.05
MAX_POLL = 5.0
VALID_STAGES = ("static", "basic", "full")
VALID_MODES = ("detect", "bypass", "stealth")
VALID_REPORT_FORMATS = ("json", "summary", "html", "paths")
# Variantes públicas aceitas pelo repack (as demais são controles
# internos do tester e não devem vir de um cliente MCP).
VALID_REPACK_VARIANTS = ("asset", "dex", "resource", "manifest", "gadget")

# Códigos próprios da camada de ferramentas (somam-se aos de sessions).
TOOL_ERROR_CODES = (
    "tool_error",
    "invalid_argument",
    "device_required",
    "timeout",
    "internal_error",
    "asc_unavailable",
)


class ToolError(Exception):
    """Erro de ferramenta com código estável e detalhes opcionais."""

    code = "tool_error"

    def __init__(
        self,
        message: str,
        *,
        code: Optional[str] = None,
        details: Optional[dict] = None,
    ) -> None:
        super().__init__(message)
        if code:
            self.code = code
        self.details = dict(details or {})

    def to_dict(self) -> dict:
        return {
            "ok": False,
            "code": self.code,
            "message": str(self),
            "details": self.details,
        }


class ToolNotFound(ToolError):
    code = "session_not_found"


class ToolBusy(ToolError):
    code = "session_busy"


class ToolTimeout(ToolError):
    code = "timeout"


class ToolInvalidState(ToolError):
    code = "invalid_session_state"


class ToolConfirmationRequired(ToolError):
    code = "confirmation_required"


class ToolDeviceRequired(ToolError):
    code = "device_required"


def _to_tool_error(exc: BaseException) -> ToolError:
    """Converte exceções internas em :class:`ToolError`."""
    if isinstance(exc, ToolError):
        return exc
    if isinstance(exc, SessionBusy):
        return ToolBusy(str(exc))
    if isinstance(exc, RunCancelled):
        return ToolError(str(exc), code="cancelled")
    if isinstance(exc, SessionNotFound):
        return ToolNotFound(str(exc))
    if isinstance(exc, SessionTimeout):
        return ToolTimeout(str(exc))
    if isinstance(exc, SessionConfirmationError):
        return ToolConfirmationRequired(str(exc), code=exc.code)
    if isinstance(exc, SessionError):
        mapped = ToolInvalidState(str(exc))
        mapped.code = getattr(exc, "code", "session_error")
        return mapped
    return ToolError(str(exc), code="internal_error")


def safe_call(func: Callable[..., dict], *args: Any, **kwargs: Any) -> dict:
    """Executa uma ferramenta convertendo erro em payload estruturado."""
    try:
        return func(*args, **kwargs)
    except BaseException as exc:  # noqa: BLE001 - fronteira da ferramenta
        return _to_tool_error(exc).to_dict()


def _clamp_timeout(value: Optional[float], default: float) -> float:
    if value is None:
        return default
    try:
        number = float(value)
    except (TypeError, ValueError):
        raise ToolError("timeout deve ser numérico", code="invalid_argument")
    if number < 0:
        raise ToolError("timeout não pode ser negativo", code="invalid_argument")
    return min(number, MAX_TIMEOUT)


def _clamp_poll(value: Optional[float], default: float = 0.5) -> float:
    """Limita o intervalo de polling para evitar leituras excessivas."""
    if value is None:
        number = default
    else:
        try:
            number = float(value)
        except (TypeError, ValueError) as exc:
            raise ToolError("poll inválido", code="invalid_argument") from exc
    return max(MIN_POLL, min(number, MAX_POLL))


def _require_session_id(session_id: Optional[str]) -> str:
    if not session_id or not str(session_id).strip():
        raise ToolError("session_id é obrigatório", code="invalid_argument")
    return str(session_id)


class RaspilotTools:
    """Fachada session-aware usada pelo futuro servidor MCP.

    Args:
        store: ``SessionStore`` compartilhado; por padrão usa o state dir.
        service_factory: injeção para testes. Recebe
            ``(config, store, resume)`` e devolve um serviço compatível
            com :class:`RaspilotService`.
        device_id: device padrão quando a chamada não informa um.
        run_timeout: teto padrão para ferramentas bloqueantes.
    """

    def __init__(
        self,
        store: Optional[SessionStore] = None,
        service_factory: Optional[Callable[[RunConfig, SessionStore, bool], Any]] = None,
        device_id: Optional[str] = None,
        run_timeout: float = 1800.0,
    ) -> None:
        self.store = store or SessionStore()
        self.service_factory = service_factory
        self.default_device = device_id or os.environ.get("RASPILOT_DEVICE")
        self.run_timeout = run_timeout
        self._executor = ThreadPoolExecutor(
            max_workers=4, thread_name_prefix="raspilot-tool"
        )

    def close(self) -> None:
        """Libera o executor usado pelas ferramentas bloqueantes."""
        self._executor.shutdown(wait=False)

    def __enter__(self) -> "RaspilotTools":
        return self

    def __exit__(self, *exc_info: Any) -> None:
        self.close()

    # -- infraestrutura -------------------------------------------------
    def _service(self, config: RunConfig, resume: bool) -> Any:
        if self.service_factory is not None:
            return self.service_factory(config, self.store, resume)
        if resume:
            return RaspilotService.resume(config, store=self.store)
        return RaspilotService.create(config, store=self.store)

    def _resolve_device(self, device_id: Optional[str]) -> str:
        serial = device_id or self.default_device
        if not serial:
            raise ToolDeviceRequired(
                "informe device_id (ou defina RASPILOT_DEVICE); "
                "seleção implícita é proibida no contrato MCP"
            )
        return str(serial)

    @staticmethod
    def _validate_mode(mode: Optional[str]) -> Optional[str]:
        """Valida ``mode`` quando informado (``None`` = padrão)."""
        if mode is None:
            return None
        if mode not in VALID_MODES:
            raise ToolError(
                f"mode inválido: {mode!r}",
                code="invalid_argument",
                details={"valid": list(VALID_MODES)},
            )
        return mode

    @staticmethod
    def _validate_variants(
        variants: Optional[Iterable[str]],
    ) -> Optional[List[str]]:
        """Normaliza e valida as variantes do repack."""
        if variants is None:
            return None
        values = [str(item) for item in variants]
        unknown = [item for item in values if item not in VALID_REPACK_VARIANTS]
        if unknown:
            raise ToolError(
                "variantes de repack desconhecidas: " + ", ".join(unknown),
                code="invalid_argument",
                details={"valid": list(VALID_REPACK_VARIANTS)},
            )
        if not values:
            raise ToolError(
                "informe ao menos uma variante de repack",
                code="invalid_argument",
                details={"valid": list(VALID_REPACK_VARIANTS)},
            )
        return values

    @staticmethod
    def _state_device(state: SessionState) -> str:
        """Resolve o device da sessão: ``state.device`` → ``config``.

        Raises:
            ToolDeviceRequired: quando a sessão não tem serial em nenhum
                dos dois lugares (seleção implícita é proibida).
        """
        serial = (state.device or {}).get("serial")
        if not serial or str(serial) == "unknown":
            serial = (state.config or {}).get("device_id")
        if not serial or str(serial) == "unknown":
            raise ToolDeviceRequired(
                "a sessão não tem device associado; crie a sessão com "
                "um device explícito antes de executar ações"
            )
        return str(serial)

    @staticmethod
    def _require_known_checks(names: Optional[Iterable[str]]) -> Optional[List[str]]:
        if names is None:
            return None
        values = [str(item) for item in names]
        unknown = [item for item in values if item not in KNOWN_CHECKS]
        if unknown:
            raise ToolError(
                "checks desconhecidos: " + ", ".join(unknown),
                code="invalid_argument",
                details={"known": list(KNOWN_CHECKS)},
            )
        return values

    def _state(self, session_id: str) -> SessionState:
        try:
            return self.store.load(_require_session_id(session_id))
        except SessionNotFound as exc:
            raise ToolNotFound(str(exc)) from exc
        except SessionError as exc:
            raise _to_tool_error(exc) from exc

    # -- ferramentas ----------------------------------------------------
    def iniciar_avaliacao(
        self,
        package_name: str,
        device_id: Optional[str] = None,
        stage: str = "full",
        mode: Optional[str] = None,
        only: Optional[Iterable[str]] = None,
        skip: Optional[Iterable[str]] = None,
        timeout: Optional[float] = None,
    ) -> dict:
        """Cria a sessão e dispara a avaliação em background.

        O retorno é imediato (``status="running"``). O timeout aqui é
        apenas o teto aceito pelo contrato; não bloqueia a criação.
        """
        if not package_name or not str(package_name).strip():
            raise ToolError("package_name é obrigatório", code="invalid_argument")
        try:
            package_name = validate_package_name(package_name)
        except ValueError as exc:
            raise ToolError(str(exc), code="invalid_argument") from exc
        try:
            require_asc()
        except AscUnavailableError as exc:
            raise ToolError(str(exc), code="asc_unavailable") from exc
        if stage not in VALID_STAGES:
            raise ToolError(
                f"stage inválido: {stage!r}",
                code="invalid_argument",
                details={"valid": list(VALID_STAGES)},
            )
        _clamp_timeout(timeout, DEFAULT_TIMEOUT)
        mode = self._validate_mode(mode)
        serial = self._resolve_device(device_id)
        config = RunConfig(
            package=str(package_name),
            device_id=serial,
            stage=stage,
            mode=mode or "bypass",
            only=self._require_known_checks(only),
            skip=self._require_known_checks(skip) or [],
            output_dir=os.environ.get("RASPILOT_OUTPUT_DIR", "reports/"),
            state_dir=str(self.store.root),
        )
        service = self._service(config, resume=False)
        try:
            service.run_async()
        except BaseException as exc:  # noqa: BLE001 - fronteira da ferramenta
            raise _to_tool_error(exc) from exc
        return {
            "session_id": service.state.session_id,
            "status": "running",
            "stage": stage,
            "package": config.package,
            "device": serial,
            "resources": service.resources(),
        }

    def status(self, session_id: str) -> dict:
        """Status consolidado da sessão (não bloqueia)."""
        return self.store.status_payload(self._state(session_id))

    def aguardar(
        self,
        session_id: str,
        timeout: Optional[float] = None,
        poll: float = 0.5,
    ) -> dict:
        """Aguarda a sessão terminar e devolve o status final."""
        session_id = _require_session_id(session_id)
        poll = _clamp_poll(poll)
        limit = _clamp_timeout(
            timeout,
            self.run_timeout,
        )
        self._state(session_id)
        from sessions import wait_for_status

        try:
            state = wait_for_status(self.store, session_id, limit, poll)
        except SessionTimeout as exc:
            raise ToolTimeout(str(exc)) from exc
        return self.store.status_payload(state)

    def cancelar(self, session_id: str) -> dict:
        """Solicita cancelamento entre checks (idempotente)."""
        session_id = _require_session_id(session_id)
        try:
            return RaspilotService.cancel_session(session_id, store=self.store)
        except SessionError as exc:
            raise _to_tool_error(exc) from exc

    def executar_check(
        self,
        session_id: str,
        check: str,
        mode: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> dict:
        """Executa um único check na sessão, preservando os demais."""
        session_id = _require_session_id(session_id)
        if check not in KNOWN_CHECKS:
            raise ToolError(
                f"check inválido: {check!r}",
                code="invalid_argument",
                details={"known": list(KNOWN_CHECKS)},
            )
        mode = self._validate_mode(mode)
        state = self._state(session_id)
        serial = self._state_device(state)
        config = self._config_from_state(state)
        config.device_id = serial
        service = self._service(config, resume=True)
        limit = _clamp_timeout(timeout, self.run_timeout)
        future = self._executor.submit(service.run_check, check, mode)
        try:
            future.result(timeout=limit)
        except FutureTimeout as exc:
            with contextlib.suppress(Exception):
                service.request_cancel()
            future.cancel()
            raise ToolTimeout(
                f"check {check} da sessão {session_id} não terminou em "
                f"{limit:g}s; cancelamento solicitado; acompanhe com status"
            ) from exc
        except BaseException as exc:  # noqa: BLE001 - fronteira da ferramenta
            raise _to_tool_error(exc) from exc
        return self.store.status_payload(service.state)

    def verificar_anti_root(self, session_id: str, timeout: Optional[float] = None) -> dict:
        return self.executar_check(session_id, "anti_root", timeout=timeout)

    def verificar_anti_frida(self, session_id: str, timeout: Optional[float] = None) -> dict:
        return self.executar_check(session_id, "anti_frida", timeout=timeout)

    def verificar_anti_tampering(self, session_id: str, timeout: Optional[float] = None) -> dict:
        return self.executar_check(session_id, "anti_tampering", timeout=timeout)

    def verificar_anti_emulator(self, session_id: str, timeout: Optional[float] = None) -> dict:
        return self.executar_check(session_id, "anti_emulator", timeout=timeout)

    def verificar_anti_hooking(self, session_id: str, timeout: Optional[float] = None) -> dict:
        return self.executar_check(session_id, "anti_hooking", timeout=timeout)

    def verificar_proxy_vpn(self, session_id: str, timeout: Optional[float] = None) -> dict:
        return self.executar_check(session_id, "anti_proxy", timeout=timeout)

    def bypass_ssl_pinning(self, session_id: str, timeout: Optional[float] = None) -> dict:
        return self.executar_check(
            session_id, "ssl_pinning", mode="bypass", timeout=timeout
        )

    def listar_sessoes(self) -> dict:
        """Lista sessões mais recentes primeiro."""
        states = self.store.list()
        return {
            "sessions": [
                {
                    "session_id": item.session_id,
                    "package": item.package,
                    "stage": item.stage,
                    "status": item.status,
                    "device": (item.device or {}).get("serial"),
                    "updated_at": item.updated_at,
                    "pending_action": (
                        (item.pending_action or {}).get("action")
                    ),
                }
                for item in states
            ],
            "total": len(states),
        }

    def obter_relatorio(
        self,
        session_id: str,
        format: str = "json",
        timeout: Optional[float] = None,
    ) -> dict:
        """Devolve o relatório salvo (JSON, summary, HTML ou caminhos).

        Não executa o pipeline: se o relatório não existe, use
        ``raspilot_generate_report`` (ou ``--stage report`` na CLI) antes.
        """
        limit = _clamp_timeout(timeout, DEFAULT_TIMEOUT)
        session_id = _require_session_id(session_id)
        if format not in VALID_REPORT_FORMATS:
            raise ToolError(
                f"format inválido: {format!r}",
                code="invalid_argument",
                details={"valid": list(VALID_REPORT_FORMATS)},
            )
        state = self._state(session_id)
        reports = dict(state.reports or {})
        if format == "paths":
            return {
                "session_id": session_id,
                "status": state.status,
                "reports": reports,
                "resources": self.store.resources(state),
            }
        key = {
            "json": "report_json",
            "summary": "summary_json",
            "html": "report_html",
        }[format]
        path = reports.get(key)
        if not path or not Path(path).is_file():
            raise ToolInvalidState(
                f"relatório {format!r} ainda não foi gerado para a sessão",
                details={"session_id": session_id, "expected": key},
            )

        def _read() -> Any:
            if format == "html":
                return Path(path).read_text(encoding="utf-8")
            with open(path, encoding="utf-8") as handle:
                return json.load(handle)

        # O timeout da ferramenta também limita a leitura do relatório
        # (um HTML grande em storage lento não pode bloquear o cliente).
        future = self._executor.submit(_read)
        try:
            content = future.result(timeout=limit)
        except FutureTimeout as exc:
            raise ToolTimeout(
                f"leitura do relatório {format!r} da sessão {session_id} "
                f"excedeu {limit:g}s"
            ) from exc
        payload: Dict[str, Any] = {
            "session_id": session_id,
            "status": state.status,
            "format": format,
            "path": path,
        }
        if format == "html":
            payload["html"] = content
        else:
            payload["document"] = content
        return payload

    def gerar_relatorio(
        self,
        session_id: str,
        write_html: bool = True,
        timeout: Optional[float] = None,
    ) -> dict:
        """Regenera JSON/HTML a partir do estado salvo, sem device."""
        session_id = _require_session_id(session_id)
        state = self._state(session_id)
        config = self._config_from_state(state)
        service = self._service(config, resume=True)
        limit = _clamp_timeout(timeout, self.run_timeout)
        future = self._executor.submit(
            service.generate_report, write_html=bool(write_html)
        )
        try:
            future.result(timeout=limit)
        except FutureTimeout as exc:
            with contextlib.suppress(Exception):
                service.request_cancel()
            raise ToolTimeout(
                f"geração de relatório da sessão {session_id} excedeu "
                f"{limit:g}s"
            ) from exc
        except BaseException as exc:  # noqa: BLE001 - fronteira
            raise _to_tool_error(exc) from exc
        payload = self.store.status_payload(service.state)
        payload["generated"] = True
        return payload

    def obter_resumo(self, session_id: str) -> dict:
        """Atalho para ``summary.json`` (quando disponível)."""
        return self.obter_relatorio(session_id, format="summary")

    def listar_recursos(self, session_id: str) -> dict:
        """Lista as URIs ``raspilot://`` estáveis da sessão."""
        state = self._state(session_id)
        return {
            "session_id": state.session_id,
            "resources": self.store.resources(state),
        }

    def testar_repack(
        self,
        session_id: str,
        variants: Optional[Iterable[str]] = None,
        gadget: Optional[str] = None,
        confirmation: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> dict:
        """Repack destrutivo em duas etapas.

        Sem ``confirmation``: persiste a ação pendente e devolve o token.
        Com ``confirmation``: consome o token (uso único) e executa o
        teste, respeitando ``timeout``.
        """
        session_id = _require_session_id(session_id)
        variants = self._validate_variants(variants)
        state = self._state(session_id)
        serial = self._state_device(state)
        config = self._config_from_state(state)
        config.device_id = serial
        service = self._service(config, resume=True)
        if not confirmation:
            try:
                return service.request_repack(
                    variants=variants, gadget=gadget
                )
            except BaseException as exc:  # noqa: BLE001 - fronteira
                raise _to_tool_error(exc) from exc
        limit = _clamp_timeout(timeout, self.run_timeout)
        future = self._executor.submit(
            service.run_repack, confirmation, variants, gadget
        )
        try:
            future.result(timeout=limit)
        except FutureTimeout as exc:
            with contextlib.suppress(Exception):
                service.request_cancel()
            future.cancel()
            raise ToolTimeout(
                f"repack da sessão {session_id} não terminou em {limit:g}s; "
                "cancelamento solicitado; acompanhe com status"
            ) from exc
        except BaseException as exc:  # noqa: BLE001 - fronteira da ferramenta
            raise _to_tool_error(exc) from exc
        return self.store.status_payload(service.state)

    def _config_from_state(self, state: SessionState) -> RunConfig:
        config_data = dict(state.config or {})
        config_data.setdefault("package", state.package)
        config_data.setdefault("state_dir", str(self.store.root))
        config_data["session_id"] = state.session_id
        serial = (state.device or {}).get("serial")
        if not serial or str(serial) == "unknown":
            serial = (state.config or {}).get("device_id")
        if serial and str(serial) != "unknown":
            config_data.setdefault("device_id", str(serial))
        known = set(RunConfig.__dataclass_fields__)
        return RunConfig(
            **{key: value for key, value in config_data.items() if key in known}
        )


__all__ = [
    "ERROR_CODES",
    "TOOL_ERROR_CODES",
    "RaspilotTools",
    "ToolBusy",
    "ToolConfirmationRequired",
    "ToolDeviceRequired",
    "ToolError",
    "ToolInvalidState",
    "ToolNotFound",
    "ToolTimeout",
    "safe_call",
]
