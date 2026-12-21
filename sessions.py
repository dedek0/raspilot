"""RASPilot — sessões persistentes.

Uma sessão é a unidade retomável de auditoria: guarda pacote, device,
identidade do APK, perfil estático, resultados por check, erros/skips,
progresso e caminhos dos relatórios em
``<state_dir>/<session_id>/``.

Layout::

    <state_dir>/<session_id>/
        session.json      estado completo (escrita atômica)
        static.json       perfil estático puro
        report.json       último documento de relatório
        summary.json      apenas o summary do relatório
        report.html       relatório HTML
        checks/<check>.json
        artifacts/        APKs do repack, quando mantidos
        logs/             espaço reservado para logs da sessão

Concorrência: cada device tem um lock em ``<state_dir>/.locks/``. O
objetivo é impedir duas execuções simultâneas no mesmo aparelho, já que
frida-server/logcat/spawn são recursos exclusivos.

Marca: RASPilot — Piloto Automático de Auditoria RASP para Android.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import os
import re
import secrets
import shutil
import threading
import time
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Optional

import paths

try:  # POSIX (Linux/macOS)
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None  # type: ignore[assignment]

logger = logging.getLogger("raspilot.sessions")

SESSION_SCHEMA = 2
DEFAULT_KEEP = 15

# Arquivos auxiliares pequenos. ``session.json`` continua sendo a fonte
# completa, mas listagem/espera/controle leem estes sidecars para evitar
# reescrever ou reinterpretar o estado inteiro a cada tick.
META_FILE = "meta.json"
PROGRESS_FILE = "progress.json"
SECRETS_FILE = "secrets.json"
CANCEL_FILE = "cancel.json"
PENDING_FILE = "pending_action.json"
LOCK_FILE = ".lock"

# Campos de configuração que nunca vão para ``session.json``.
SECRET_CONFIG_KEYS = ("tamper_key_pass", "tamper_store_pass")

# Um ``running`` sem PID vivo é órfão. Quando não há PID (sessão antiga),
# o heartbeat é a única evidência: passado esse teto, também é órfão.
RUNNING_STALE_SECONDS = 900.0
ACTION_TTL_SECONDS = 900.0
# Sessões ``pending`` recém-criadas por outro processo não podem ser
# removidas pela retenção antes deste intervalo. Caso contrário, um
# ``prune()`` disparado por um runner poderia apagar uma sessão que
# acabou de ser criada por um cliente MCP.
PENDING_GRACE_SECONDS = 300.0

# Status possíveis de uma sessão. ``interrupted`` é atribuído quando o
# processo dono do ``running`` morreu (queda/restart) e ninguém fechou a
# sessão; não é o mesmo que ``cancelled`` (pedido explícito).
SESSION_STATUSES = (
    "pending",
    "running",
    "succeeded",
    "succeeded_with_errors",
    "failed",
    "cancelled",
    "interrupted",
)

# Códigos estáveis expostos aos clientes (CLI/MCP). O código é estável;
# a mensagem não é contrato.
ERROR_CODES = (
    "session_error",
    "session_not_found",
    "session_busy",
    "invalid_session_state",
    "confirmation_required",
    "confirmation_expired",
    "confirmation_mismatch",
    "invalid_confirmation",
    "device_required",
    "device_mismatch",
    "check_error",
    "connect_error",
    "pipeline_error",
    "cancelled",
    "timeout",
    "interrupted",
    "partial",
)

# Ordem das etapas analíticas. Relatório não é etapa: é uma ação sobre
# o estado já existente. As fases internas de detecção/bypass pertencem
# à etapa ``basic``; ``full`` = ``basic`` + repack destrutivo.
STAGE_ORDER = {
    "created": 0,
    "static": 1,
    "basic": 2,
    "full": 3,
}
LEGACY_STAGES = ("detect", "bypass")
LEGACY_STAGE_ERROR = (
    "sessão criada antes do redesenho de etapas (detect/bypass); "
    "crie uma nova sessão com --stage static, basic ou full"
)

# Tradução do status do relatório para o ``outcome`` estável do status
# MCP/CLI. Sem isso, um check reportado como SKIP apareceria como "ok"
# apenas porque não tinha ``skipped``/``error`` no resultado bruto.
_OUTCOME_BY_STATUS = {
    "OK": "ok",
    "FALHOU": "failed",
    "SKIP": "skipped",
    "N/A": "not_applicable",
    "ERROR": "error",
}


class SessionError(Exception):
    """Erro de sessão (estado inválido, incompatível ou inexistente)."""

    code = "session_error"


class SessionNotFound(SessionError):
    """Sessão inexistente."""

    code = "session_not_found"


class SessionBusy(SessionError):
    """Já existe uma execução em andamento no mesmo device."""

    code = "session_busy"


class SessionTimeout(SessionError):
    """A sessão não saiu de ``running``/``pending`` dentro do timeout."""

    code = "timeout"


class SessionConfirmationError(SessionError):
    """Confirmação de ação destrutiva ausente, inválida ou expirada."""

    code = "confirmation_required"

    def __init__(self, message: str, code: Optional[str] = None) -> None:
        super().__init__(message)
        if code:
            self.code = code


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_iso(value: Optional[str]) -> Optional[datetime]:
    """Converte um timestamp ISO em ``datetime`` UTC (ou ``None``)."""
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _age_seconds(value: Optional[str]) -> Optional[float]:
    parsed = _parse_iso(value)
    if parsed is None:
        return None
    return max(0.0, (datetime.now(timezone.utc) - parsed).total_seconds())


def _pid_alive(pid: Any) -> bool:
    """``True`` se o PID existe (ou não pode ser checado por permissão)."""
    try:
        value = int(pid)
    except (TypeError, ValueError):
        return False
    if value <= 0:
        return False
    try:
        os.kill(value, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except (OSError, ValueError):
        return False
    return True


def _public_action(pending: Optional[dict], reveal_token: bool = False) -> Optional[dict]:
    """Versão pública de ``pending_action`` (sem vazar o token por padrão)."""
    if not pending:
        return None
    public = {
        key: pending[key]
        for key in (
            "action",
            "created_at",
            "expires_at",
            "session_id",
            "device",
            "payload",
        )
        if key in pending
    }
    if reveal_token:
        public["confirmation_token"] = pending.get("token")
    return public


def _slug(value: str) -> str:
    return re.sub(r"[^a-zA-Z0-9._-]+", "_", value or "").strip("_") or "app"


def _split_config(config: Optional[dict]) -> tuple[dict, dict]:
    """Separa a configuração pública dos segredos do repack."""
    public = dict(config or {})
    secrets_payload: dict = {}
    for key in SECRET_CONFIG_KEYS:
        if key in public:
            value = public.pop(key)
            if value not in (None, ""):
                secrets_payload[key] = value
    return public, secrets_payload


def _token_hash(token: str) -> str:
    """Hash estável do token; o plaintext nunca é persistido."""
    return hashlib.sha256(str(token or "").encode("utf-8")).hexdigest()


def _atomic_write(path: Path, data: str, mode: Optional[int] = None) -> None:
    """Grava ``data`` em ``path`` via arquivo temporário + ``os.replace``."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(
        f".{path.name}.tmp.{os.getpid()}.{threading.get_ident()}"
    )
    try:
        with open(tmp, "w", encoding="utf-8") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        if mode is not None:
            with contextlib.suppress(OSError):
                os.chmod(tmp, mode)
        os.replace(tmp, path)
        if mode is not None:
            with contextlib.suppress(OSError):
                os.chmod(path, mode)
    finally:
        with contextlib.suppress(OSError):
            if tmp.exists():
                tmp.unlink()


def _read_json(path: Path) -> dict:
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


@dataclass
class SessionState:
    """Estado serializável de uma auditoria."""

    session_id: str
    package: str
    directory: str
    created_at: str
    updated_at: str
    schema_version: int = SESSION_SCHEMA
    device: Optional[dict] = None
    apk: Optional[dict] = None
    config: dict = field(default_factory=dict)
    stage: str = "created"
    status: str = "pending"
    mode: str = "bypass"
    static: Optional[dict] = None
    results: Dict[str, dict] = field(default_factory=dict)
    timings: Dict[str, float] = field(default_factory=dict)
    skips: Dict[str, str] = field(default_factory=dict)
    errors: List[dict] = field(default_factory=list)
    invalidations: List[dict] = field(default_factory=list)
    reports: Dict[str, str] = field(default_factory=dict)
    progress: dict = field(default_factory=dict)
    run_context: dict = field(default_factory=dict)
    metadata: dict = field(default_factory=dict)
    last_action: str = ""
    cancel_requested: bool = False
    pending_action: Optional[dict] = None

    def touch(self) -> None:
        """Atualiza ``updated_at``."""
        self.updated_at = _now()

    def advance(self, stage: str) -> None:
        """Avança a etapa sem nunca regredir."""
        if STAGE_ORDER.get(stage, 0) >= STAGE_ORDER.get(self.stage, 0):
            self.stage = stage

    def is_active(self) -> bool:
        """``True`` enquanto a sessão pode receber novas etapas/consultas."""
        return self.status in ("pending", "running")

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict, directory: str = "") -> "SessionState":
        known = {item.name for item in cls.__dataclass_fields__.values()}
        state = cls(
            **{key: value for key, value in data.items() if key in known}
        )
        if directory:
            state.directory = directory
        return state


class SessionStore:
    """Leitura/escrita de sessões em disco."""

    def __init__(self, root: Optional[str] = None, keep: Optional[int] = None) -> None:
        self.root = paths.state_dir(root)
        self.keep = int(
            keep
            or os.environ.get("RASPILOT_SESSIONS_KEEP")
            or DEFAULT_KEEP
        )

    # -- caminhos ------------------------------------------------------
    def session_dir(self, session_id: str) -> Path:
        value = str(session_id or "")
        if (
            not re.fullmatch(r"[A-Za-z0-9._-]+", value)
            or value in (".", "..")
            or value.startswith(".")
            or any(part.startswith(".") for part in value.split("/"))
        ):
            raise SessionNotFound(f"session_id inválido: {session_id!r}")
        return self.root / value

    def path(self, state: SessionState, *parts: str) -> Path:
        """Caminho dentro da sessão, ancorado em ``state.directory``.

        ``session_id`` não é usado para montar o caminho: se um diretório
        de sessão for copiado/renomeado (ou o ``session.json`` apontar
        para outro ID), gravar pelo ID original escreveria na sessão
        errada. ``load()`` recusa a divergência de ID; este método ainda
        usa o diretório carregado como fonte da verdade.
        """
        directory = Path(state.directory) if state.directory else self.session_dir(
            state.session_id
        )
        return directory.joinpath(*parts)

    # -- sidecars pequenos ---------------------------------------------
    def _sidecar_path(self, session_id: str, name: str) -> Path:
        return self.session_dir(session_id) / name

    def _sidecar_in(self, directory: Path | str, name: str) -> Path:
        """Sidecar dentro do diretório efetivamente carregado."""
        return Path(directory) / name

    def _state_sidecar(self, state: SessionState, name: str) -> Path:
        return self._sidecar_in(
            state.directory or self.session_dir(state.session_id), name
        )

    def _write_meta(self, state: SessionState) -> None:
        pending = state.pending_action or {}
        meta = {
            "session_id": state.session_id,
            "package": state.package,
            "directory": state.directory,
            "created_at": state.created_at,
            "updated_at": state.updated_at,
            "schema_version": state.schema_version,
            "stage": state.stage,
            "status": state.status,
            "mode": state.mode,
            "device": state.device,
            "last_action": state.last_action,
            "pending_action": (
                {
                    key: pending[key]
                    for key in ("action", "created_at", "expires_at", "device")
                    if key in pending
                }
                if pending
                else None
            ),
        }
        _atomic_write(
            self._state_sidecar(state, META_FILE),
            json.dumps(meta, ensure_ascii=False, indent=2) + "\n",
            mode=0o600,
        )

    def _write_progress(self, state: SessionState) -> None:
        payload = {
            "session_id": state.session_id,
            "status": state.status,
            "updated_at": state.updated_at,
            "cancel_requested": bool(state.cancel_requested),
            "progress": dict(state.progress or {}),
        }
        _atomic_write(
            self._state_sidecar(state, PROGRESS_FILE),
            json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
            mode=0o600,
        )

    def read_cancel(self, session_id: str) -> Optional[bool]:
        """Lê o sidecar ``cancel.json`` sem reler o estado completo."""
        return self._read_cancel(session_id)

    def save_progress(self, state: SessionState) -> None:
        """Persiste apenas progresso/meta durante a execução de checks.

        O ``session.json`` completo (com perfil estático e resultados
        acumulados) só é regravado no início e no fim da execução; cada
        check atualiza os sidecars pequenos, evitando O(checks) reescritas
        de megabytes.
        """
        state.touch()
        self._write_meta(state)
        self._write_progress(state)

    def _write_secrets(self, state: SessionState, payload: dict) -> None:
        path = self._state_sidecar(state, SECRETS_FILE)
        existing: dict = {}
        if path.is_file():
            with contextlib.suppress(OSError, ValueError):
                existing = _read_json(path)
        existing.update(payload)
        _atomic_write(
            path,
            json.dumps(existing, ensure_ascii=False, indent=2) + "\n",
            mode=0o600,
        )

    def load_secrets(self, session_id: str) -> dict:
        """Carrega segredos do sidecar (uso interno, nunca servido por MCP)."""
        path = self._sidecar_path(session_id, SECRETS_FILE)
        if not path.is_file():
            return {}
        try:
            data = _read_json(path)
        except (OSError, ValueError):
            logger.warning("secrets.json inválido em %s", session_id)
            return {}
        return data if isinstance(data, dict) else {}

    def _write_cancel(self, state: SessionState, value: bool) -> None:
        _atomic_write(
            self._state_sidecar(state, CANCEL_FILE),
            json.dumps(
                {"cancel_requested": bool(value), "updated_at": _now()},
                ensure_ascii=False,
                indent=2,
            )
            + "\n",
            mode=0o600,
        )

    def _read_cancel_at(self, directory: Path | str) -> Optional[bool]:
        path = self._sidecar_in(directory, CANCEL_FILE)
        if not path.is_file():
            return None
        try:
            data = _read_json(path)
        except (OSError, ValueError):
            return None
        return bool((data or {}).get("cancel_requested"))

    def _read_cancel(self, session_id: str) -> Optional[bool]:
        return self._read_cancel_at(self.session_dir(session_id))

    def _write_pending(
        self, state: SessionState, pending: Optional[dict]
    ) -> None:
        _atomic_write(
            self._state_sidecar(state, PENDING_FILE),
            json.dumps(pending, ensure_ascii=False, indent=2) + "\n",
            mode=0o600,
        )

    def _read_pending_at(self, directory: Path | str) -> Optional[dict]:
        path = self._sidecar_in(directory, PENDING_FILE)
        if not path.is_file():
            return None
        try:
            data = _read_json(path)
        except (OSError, ValueError):
            return None
        return data if isinstance(data, dict) else None

    def _read_pending(self, session_id: str) -> Optional[dict]:
        return self._read_pending_at(self.session_dir(session_id))

    def _read_progress_at(self, directory: Path | str) -> Optional[dict]:
        path = self._sidecar_in(directory, PROGRESS_FILE)
        if not path.is_file():
            return None
        try:
            data = _read_json(path)
        except (OSError, ValueError):
            return None
        return data if isinstance(data, dict) else None

    def read_progress(self, session_id: str) -> Optional[dict]:
        """Lê o sidecar ``progress.json`` (ou ``None`` se ausente/inválido)."""
        return self._read_progress_at(self.session_dir(session_id))

    @contextlib.contextmanager
    def _session_lock(self, session_id: str) -> Iterator[None]:
        """Lock exclusivo por sessão (``<session>/.lock``)."""
        if fcntl is None:  # pragma: no cover - Windows
            yield
            return
        directory = self.session_dir(session_id)
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / LOCK_FILE
        fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            with contextlib.suppress(OSError):
                fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

    def public_state(self, state: SessionState) -> dict:
        """Estado sem segredos nem hash de token, para ``--show-session``."""
        data = state.to_dict()
        public_config, _ = _split_config(state.config)
        data["config"] = public_config
        data["pending_action"] = _public_action(state.pending_action)
        return data

    # -- criação/carga --------------------------------------------------
    def create(
        self,
        package: str,
        config: Any = None,
        device: Optional[dict] = None,
        apk: Optional[dict] = None,
    ) -> SessionState:
        """Cria uma sessão vazia com ID estável e único."""
        now = _now()
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        session_id = (
            f"{stamp}_{_slug(package)}_{uuid.uuid4().hex[:6]}"
        )
        directory = self.session_dir(session_id)
        directory.mkdir(parents=True, exist_ok=False, mode=0o700)
        for sub in ("checks", "artifacts", "logs"):
            (directory / sub).mkdir(exist_ok=True, mode=0o700)
        config_dict = (
            asdict(config) if hasattr(config, "__dataclass_fields__") else dict(config or {})
        )
        state = SessionState(
            session_id=session_id,
            package=package,
            directory=str(directory.resolve()),
            created_at=now,
            updated_at=now,
            device=device,
            apk=apk,
            config=config_dict,
            metadata={
                "tool_name": "RASPilot",
                "tool_version": _tool_version(),
            },
        )
        self.save(state)
        self.prune()
        return state

    def load(self, session_id: str, reconcile: bool = True) -> SessionState:
        """Carrega ``session.json`` de uma sessão existente.

        Args:
            session_id: ID da sessão.
            reconcile: Quando ``True`` (padrão), uma sessão ``running``
                cujo processo dono morreu é marcada como ``interrupted``.
                A checagem usa o PID gravado no heartbeat; sessões antigas
                (sem PID) usam o tempo desde ``updated_at``.
        """
        directory = self.session_dir(session_id)
        path = directory / "session.json"
        if not path.is_file():
            raise SessionNotFound(f"sessão não encontrada: {session_id}")
        try:
            data = _read_json(path)
        except (OSError, ValueError) as exc:
            raise SessionError(
                f"session.json inválido em {session_id}: {exc}"
            ) from exc
        version = int(data.get("schema_version") or 0)
        if version > SESSION_SCHEMA:
            raise SessionError(
                f"sessão {session_id} usa schema {version}; "
                f"esta versão suporta até {SESSION_SCHEMA}"
            )
        stored_id = str(data.get("session_id") or "")
        if stored_id and stored_id != session_id:
            # Copiar/renomear um diretório não pode fazer a sessão nova
            # escrever na original. O ID é parte do caminho e do contrato
            # de recursos; divergência é estado inválido, não sinônimo.
            raise SessionError(
                f"session.json em {session_id} declara o ID {stored_id!r}; "
                "o diretório e o ID da sessão precisam coincidir"
            )
        state = SessionState.from_dict(data, directory=str(directory.resolve()))
        # Sidecars de controle têm precedência: um save do runner não pode
        # apagar um cancelamento ou uma ação pendente gravada por outro
        # processo. Sessões antigas (sem sidecar) continuam válidas.
        stored_cancel = self._read_cancel_at(directory)
        if stored_cancel is not None:
            state.cancel_requested = stored_cancel
        pending_path = self._sidecar_in(directory, PENDING_FILE)
        if pending_path.is_file():
            state.pending_action = self._read_pending_at(directory)
        progress_sidecar = self._read_progress_at(directory)
        if progress_sidecar and isinstance(progress_sidecar.get("progress"), dict):
            state.progress = dict(progress_sidecar["progress"])
        if reconcile:
            self.reconcile(state)
        return state

    def reconcile(
        self, state: SessionState, stale_after: float = RUNNING_STALE_SECONDS
    ) -> bool:
        """Fecha sessões ``running`` órfãs após queda do processo dono.

        Returns:
            ``True`` quando o estado foi corrigido e regravado.
        """
        if state.status != "running":
            return False
        progress = state.progress or {}
        owner = progress.get("pid")
        heartbeat = progress.get("heartbeat_at") or state.updated_at
        age = _age_seconds(heartbeat)
        if owner is not None:
            orphaned = not _pid_alive(owner)
            reason = (
                f"o processo {owner} que executava a sessão não existe mais"
            )
        else:
            orphaned = age is not None and age > stale_after
            reason = (
                "sessão em execução sem heartbeat recente "
                f"({age if age is not None else '?'}s)"
            )
        if not orphaned:
            return False
        state.status = "interrupted"
        state.progress = dict(progress)
        state.progress.update({
            "interrupted": True,
            "finished_at": _now(),
            "current_check": None,
            "updated_at": _now(),
        })
        state.errors.append({
            "check": "pipeline",
            "error": f"execução interrompida: {reason}",
            "code": "interrupted",
            "timestamp": _now(),
            **(
                {"run_id": progress.get("run_id")}
                if progress.get("run_id")
                else {}
            ),
        })
        self.save(state)
        logger.warning(
            "Sessão %s marcada como interrupted (%s)",
            state.session_id,
            reason,
        )
        return True

    def list(self) -> List[SessionState]:
        """Lista sessões, mais recentes primeiro.

        Prefere ``meta.json`` (pequeno) e só cai para ``session.json``
        quando o sidecar não existe. Diretórios corrompidos são ignorados
        com aviso em vez de quebrar a listagem/criação.
        """
        if not self.root.is_dir():
            return []
        states: List[SessionState] = []
        for child in self.root.iterdir():
            if not child.is_dir() or child.name.startswith("."):
                continue
            state: Optional[SessionState] = None
            meta_path = child / META_FILE
            if meta_path.is_file():
                try:
                    data = _read_json(meta_path)
                    meta_id = str(data.get("session_id") or "")
                    if meta_id and meta_id != child.name:
                        raise ValueError(
                            f"meta.json declara {meta_id!r} em {child.name!r}"
                        )
                    state = SessionState.from_dict(
                        data, directory=str(child.resolve())
                    )
                    progress = self._read_progress_at(child)
                    if progress and isinstance(progress.get("progress"), dict):
                        state.progress = progress["progress"]
                    stored_cancel = self._read_cancel_at(child)
                    if stored_cancel is not None:
                        state.cancel_requested = stored_cancel
                    pending_path = child / PENDING_FILE
                    if pending_path.is_file():
                        state.pending_action = self._read_pending_at(child)
                    if state.status == "running":
                        # Reconciliar pode regravar o estado; nesse caso é
                        # preciso a cópia completa, não só o meta.json.
                        state = self.load(child.name)
                    else:
                        self.reconcile(state)
                except (
                    OSError,
                    ValueError,
                    TypeError,
                    AttributeError,
                    KeyError,
                ):
                    logger.warning(
                        "meta.json inválido em %s; usando session.json",
                        child,
                        exc_info=True,
                    )
                    state = None
            if state is None:
                try:
                    state = self.load(child.name)
                except (
                    OSError,
                    ValueError,
                    TypeError,
                    AttributeError,
                    KeyError,
                    SessionError,
                ) as exc:
                    logger.warning(
                        "Sessão ignorada por estado inválido: %s (%s)",
                        child,
                        exc,
                    )
                    continue
            states.append(state)
        states.sort(key=lambda item: item.updated_at, reverse=True)
        return states

    # -- persistência ---------------------------------------------------
    def save(self, state: SessionState) -> None:
        """Grava ``session.json`` de forma atômica.

        Segredos vão para ``secrets.json`` (0600); o token de confirmação
        só existe como hash no sidecar de ação pendente. ``cancel.json`` e
        ``pending_action.json`` nunca são reescritos por este método, para
        que o save de um runner não apague mudanças externas.
        """
        state.touch()
        public_config, secrets_payload = _split_config(state.config)
        data = state.to_dict()
        data["config"] = public_config
        data["pending_action"] = None
        path = self.path(state, "session.json")
        _atomic_write(
            path,
            json.dumps(data, ensure_ascii=False, indent=2) + "\n",
            mode=0o600,
        )
        if secrets_payload:
            self._write_secrets(state, secrets_payload)
        self._write_meta(state)
        self._write_progress(state)

    def write_json(self, state: SessionState, name: str, payload: Any) -> Path:
        """Grava um JSON auxiliar dentro da sessão."""
        path = self.path(state, name)
        _atomic_write(
            path,
            json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
            mode=0o600,
        )
        return path

    def write_text(self, state: SessionState, name: str, payload: str) -> Path:
        """Grava um texto auxiliar dentro da sessão."""
        path = self.path(state, name)
        _atomic_write(path, payload, mode=0o600)
        return path

    # -- ações destrutivas (confirmação em duas etapas) -----------------
    def request_action(
        self,
        state: SessionState,
        action: str,
        payload: Optional[dict] = None,
        ttl: float = ACTION_TTL_SECONDS,
        device: Optional[str] = None,
    ) -> dict:
        """Registra uma ação pendente na própria sessão.

        O token é único, fica ligado ao ``session_id`` e ao device do
        momento do pedido e só pode ser consumido uma vez. Nada é
        executado nesta etapa: a chamada seguinte deve apresentar o
        token (``confirm_action``).
        """
        created = datetime.now(timezone.utc)
        token = secrets.token_urlsafe(24)
        serial = device or (state.device or {}).get("serial") or ""
        pending = {
            "action": action,
            "token_hash": _token_hash(token),
            "created_at": created.isoformat(),
            "expires_at": (created + timedelta(seconds=ttl)).isoformat(),
            "session_id": state.session_id,
            "device": serial,
            "payload": dict(payload or {}),
        }
        with self._session_lock(state.session_id):
            state.pending_action = pending
            self._write_pending(state, pending)
            self.save(state)
        # O plaintext só existe na resposta ao solicitante, nunca no disco.
        response = {
            key: value
            for key, value in pending.items()
            if key != "token_hash"
        }
        response["token"] = token
        response["confirmation_token"] = token
        return response

    def clear_action(self, state: SessionState) -> None:
        """Remove qualquer ação pendente da sessão."""
        if state.pending_action is not None:
            with self._session_lock(state.session_id):
                state.pending_action = None
                self._write_pending(state, None)
                self.save(state)

    def confirm_action(
        self,
        state: SessionState,
        token: str,
        action: Optional[str] = None,
        device: Optional[str] = None,
    ) -> dict:
        """Consome uma ação pendente e devolve o payload confirmado.

        A validação e o consumo acontecem sob ``<session>/.lock`` e sobre
        uma leitura fresca do disco: duas cópias carregadas não conseguem
        consumir o mesmo token, e o token só vale para o payload original.

        Raises:
            SessionConfirmationError: sem ação pendente, token inválido,
                ação diferente, device diferente ou confirmação expirada.
        """
        with self._session_lock(state.session_id):
            fresh = self.load(state.session_id, reconcile=False)
            pending = fresh.pending_action
            if not pending:
                state.pending_action = None
                raise SessionConfirmationError(
                    "nenhuma ação pendente para esta sessão; "
                    "solicite a confirmação primeiro",
                    code="confirmation_required",
                )
            if action and pending.get("action") != action:
                raise SessionConfirmationError(
                    f"a ação pendente é {pending.get('action')!r}, "
                    f"não {action!r}",
                    code="confirmation_mismatch",
                )
            if pending.get("session_id") != state.session_id:
                raise SessionConfirmationError(
                    "a confirmação pertence a outra sessão",
                    code="confirmation_mismatch",
                )
            stored_hash = str(pending.get("token_hash") or "")
            if stored_hash:
                valid_token = secrets.compare_digest(
                    stored_hash, _token_hash(token)
                )
            else:
                # Compatibilidade com sessões antigas que guardavam o token.
                valid_token = secrets.compare_digest(
                    str(pending.get("token") or ""), str(token or "")
                )
            if not valid_token:
                raise SessionConfirmationError(
                    "token de confirmação inválido",
                    code="invalid_confirmation",
                )
            saved_device = pending.get("device")
            if device and saved_device and saved_device != "unknown" and (
                saved_device != device
            ):
                raise SessionConfirmationError(
                    f"a confirmação foi emitida para o device {saved_device}, "
                    f"não para {device}",
                    code="confirmation_mismatch",
                )
            expires = _parse_iso(pending.get("expires_at"))
            if expires is not None and datetime.now(timezone.utc) > expires:
                fresh.pending_action = None
                self._write_pending(state, None)
                self.save(fresh)
                state.pending_action = None
                raise SessionConfirmationError(
                    "confirmação expirada; solicite uma nova",
                    code="confirmation_expired",
                )
            confirmed = dict(pending.get("payload") or {})
            fresh.pending_action = None
            self._write_pending(state, None)
            self.save(fresh)
            state.pending_action = None
            return confirmed

    def clear_cancel(self, state: SessionState) -> None:
        """Consome/limpa um pedido de cancelamento que não pôde ser honrado.

        Chamado quando uma execução já terminou com sucesso: o pedido
        tardio não pode envenenar a sessão nem bloquear retomadas.
        """
        state.cancel_requested = False
        state.progress = dict(state.progress or {})
        state.progress.pop("cancel_requested_at", None)
        with self._session_lock(state.session_id):
            fresh = self.load(state.session_id, reconcile=False)
            fresh.cancel_requested = False
            with contextlib.suppress(OSError):
                self._sidecar_in(Path(fresh.directory), CANCEL_FILE).unlink()

    def request_cancel(self, state: SessionState) -> bool:
        """Solicita cancelamento apenas para sessões ainda ativas.

        O flag vive em ``cancel.json``; um save posterior do runner não o
        apaga. Cancelar uma sessão já encerrada é um no-op.
        """
        if state.status not in ("pending", "running"):
            return False
        state.cancel_requested = True
        state.progress = dict(state.progress or {})
        state.progress["cancel_requested_at"] = _now()
        state.progress["updated_at"] = _now()
        self._write_cancel(state, True)
        return True

    # -- leitura agregada (CLI/MCP) -------------------------------------
    def status_payload(self, state: SessionState) -> dict:
        """Payload estável de ``status`` para CLI, testes e MCP.

        Não executa checks: lê ``session.json`` e os artefatos já
        gravados. Inclui caminhos de relatório, recursos e códigos de
        erro/skip/cancelamento.
        """
        from reporter import Reporter

        checks: Dict[str, dict] = {}
        for name, result in (state.results or {}).items():
            payload = result if isinstance(result, dict) else {}
            if payload.get("skipped"):
                outcome = "skipped"
            elif payload.get("error"):
                outcome = "error"
            else:
                try:
                    status, _summary = Reporter._status_for(name, payload)
                    outcome = _OUTCOME_BY_STATUS.get(str(status), "error")
                except Exception:
                    outcome = "error"
            checks[name] = {
                "outcome": outcome,
                "skip_reason": payload.get("skip_reason"),
                "error": payload.get("error"),
            }
        for name, reason in (state.skips or {}).items():
            checks.setdefault(
                name,
                {"outcome": "skipped", "skip_reason": reason, "error": None},
            )
        progress = dict(state.progress or {})
        raw_errors = list(state.errors or [])
        # Erros são escopados por execução: um erro antigo não pode
        # definir o ``error_code`` de uma execução posterior bem-sucedida.
        # Sessões legadas (sem ``run_id``) continuam expondo o histórico.
        run_id = progress.get("run_id")
        if run_id:
            raw_errors = [
                item for item in raw_errors if item.get("run_id") == run_id
            ]
        errors = [
            {
                "check": item.get("check"),
                "error": item.get("error"),
                "code": item.get("code") or "check_error",
                "timestamp": item.get("timestamp"),
            }
            for item in raw_errors
        ]
        if state.status == "cancelled":
            error_code = "cancelled"
        elif state.status == "interrupted":
            error_code = "interrupted"
        elif state.status == "succeeded":
            error_code = None
        elif state.status == "succeeded_with_errors":
            error_code = "partial"
        elif errors:
            error_code = errors[-1]["code"]
        elif state.status == "failed":
            error_code = "pipeline_error"
        else:
            error_code = None
        reports = dict(state.reports or {})
        resources = self.resources(state)
        device = state.device or {}
        payload = {
            "session_id": state.session_id,
            "package": state.package,
            "stage": state.stage,
            "status": state.status,
            "mode": state.mode,
            "device": {
                key: device.get(key)
                for key in ("serial", "model", "android_version", "abi")
                if device.get(key) is not None
            },
            "created_at": state.created_at,
            "updated_at": state.updated_at,
            "cancel_requested": bool(state.cancel_requested),
            "error_code": error_code,
            "progress": dict(state.progress or {}),
            "checks": checks,
            "skips": dict(state.skips or {}),
            "errors": errors,
            "reports": reports,
            "report_json": reports.get("report_json"),
            "report_html": reports.get("report_html"),
            "summary_json": reports.get("summary_json"),
            "resources": resources,
            "pending_action": _public_action(state.pending_action),
        }
        summary_path = reports.get("summary_json")
        if summary_path:
            with contextlib.suppress(OSError, ValueError):
                summary = _read_json(Path(summary_path))
                payload["summary"] = summary
                for name, item in summary.items():
                    if name in checks and isinstance(item, dict):
                        status = item.get("status")
                        checks[name]["status"] = status
                        mapped = _OUTCOME_BY_STATUS.get(str(status or ""))
                        if mapped:
                            checks[name]["outcome"] = mapped
        return payload

    def pending_action_payload(
        self, state: SessionState, reveal_token: bool = False
    ) -> Optional[dict]:
        """Ação pendente em formato público (token só quando pedido)."""
        return _public_action(state.pending_action, reveal_token)

    # -- retenção -------------------------------------------------------
    def prune(
        self,
        keep: Optional[int] = None,
        exclude: Iterable[str] = (),
    ) -> List[str]:
        """Remove as sessões mais antigas, mantendo as ``keep`` recentes.

        Sessões em execução (``status == "running"``) nunca são removidas.

        Returns:
            IDs removidos.
        """
        limit = int(keep or self.keep)
        excluded = set(exclude or ())
        states = [item for item in self.list() if item.session_id not in excluded]
        removed: List[str] = []
        for state in states[limit:]:
            if state.status == "running":
                continue
            if state.status == "pending":
                # Outro processo pode ter criado a sessão agora e ainda
                # não ter gravado ``running``. A retenção não pode
                # apagá-la no intervalo entre a criação e o start.
                age = _age_seconds(state.updated_at)
                if age is None or age < PENDING_GRACE_SECONDS:
                    continue
            shutil.rmtree(state.directory, ignore_errors=True)
            removed.append(state.session_id)
        if removed:
            logger.info("Retenção: %d sessão(ões) removida(s)", len(removed))
        return removed

    # -- lock por device ------------------------------------------------
    @contextlib.contextmanager
    def lock(self, key: str, timeout: float = 0.0) -> Iterator[None]:
        """Adquire um lock exclusivo por device.

        Args:
            key: Chave lógica (``device:<serial>``).
            timeout: Espera máxima em segundos (0 = falha imediata).

        Raises:
            SessionBusy: quando outra execução detém o lock.
        """
        if fcntl is None:  # pragma: no cover - Windows
            yield
            return
        locks = self.root / ".locks"
        locks.mkdir(parents=True, exist_ok=True)
        path = locks / f"{_slug(key)}.lock"
        fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
        deadline = time.monotonic() + max(0.0, timeout)
        try:
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        holder = ""
                        with contextlib.suppress(OSError):
                            holder = os.pread(fd, 500, 0).decode(
                                "utf-8", "replace"
                            ).strip()
                        raise SessionBusy(
                            f"já existe uma execução em andamento ({key}). "
                            f"{holder or 'lock ocupado'}"
                        )
                    time.sleep(0.2)
            info = json.dumps(
                {"pid": os.getpid(), "key": key, "since": _now()}
            )
            os.ftruncate(fd, 0)
            os.pwrite(fd, info.encode("utf-8"), 0)
            yield
        finally:
            with contextlib.suppress(OSError):
                os.ftruncate(fd, 0)
                fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

    # -- recursos MCP ----------------------------------------------------
    def resources(self, state: SessionState) -> Dict[str, str]:
        """Catálogo de URIs estáveis da sessão.

        As URIs são as planejadas para o MCP; os valores são caminhos
        absolutos. Recursos ainda inexistentes simplesmente não existem
        no disco, mas a URI é estável desde a criação da sessão.
        """
        base = f"raspilot://sessions/{state.session_id}"
        resources = {
            "raspilot://sessions": str(self.root),
            f"{base}/session.json": str(self.path(state, "session.json")),
            f"{base}/summary.json": str(self.path(state, "summary.json")),
            f"{base}/report.json": str(self.path(state, "report.json")),
            f"{base}/report.html": str(self.path(state, "report.html")),
            f"{base}/static.json": str(self.path(state, "static.json")),
        }
        for check in sorted(state.results):
            resources[f"{base}/checks/{check}.json"] = str(
                self.path(state, "checks", f"{check}.json")
            )
        return resources


def wait_for_status(
    store: SessionStore,
    session_id: str,
    timeout: float = 0.0,
    poll: float = 0.5,
) -> SessionState:
    """Aguarda a sessão sair de ``pending``/``running``.

    A leitura é feita do disco, então funciona entre processos (CLI,
    servidor MCP e executor). Não segura lock e não interfere na
    execução; serve para o timeout por ferramenta. No primeiro tick o
    estado completo é reconciliado para detectar sessões órfãs sem
    esperar o timeout inteiro.

    Raises:
        SessionTimeout: quando o prazo termina com a sessão ainda ativa.
    """
    deadline = time.monotonic() + max(0.0, float(timeout))
    first = True
    while True:
        if first:
            first = False
            state = store.load(session_id)
            if not state.is_active():
                return state
        else:
            hint = store.read_progress(session_id)
            if hint is not None:
                status = str(hint.get("status") or "")
                if status and status not in ("pending", "running"):
                    return store.load(session_id)
            else:
                state = store.load(session_id)
                if not state.is_active():
                    return state
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            current = store.read_progress(session_id) or {}
            status = current.get("status") or "?"
            raise SessionTimeout(
                f"sessão {session_id} continua em {status!r} "
                f"após {timeout:g}s"
            )
        time.sleep(min(max(0.01, poll), remaining))


def _tool_version() -> str:
    try:
        from device_manager import TOOL_VERSION

        return TOOL_VERSION
    except Exception:  # pragma: no cover
        return "unknown"
