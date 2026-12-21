"""Contrato das ferramentas session-aware (pré-MCP), sem device real."""

from __future__ import annotations

import json
import os
from concurrent.futures import Future
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

import service as service_mod
from mcp_api import (
    RaspilotTools,
    ToolConfirmationRequired,
    ToolDeviceRequired,
    ToolError,
    ToolInvalidState,
    ToolNotFound,
    ToolTimeout,
    safe_call,
)
from service import RaspilotService, RunConfig
from sessions import SessionConfirmationError, SessionStore


@pytest.fixture(autouse=True)
def _default_static_profile(monkeypatch):
    """Perfil ASC mínimo para testes de serviço sem device real."""
    profile = {
        "available": True,
        "engine": "asc",
        "apk": {"sha256": "same"},
        "summary": {"vectors": {}},
    }
    monkeypatch.setattr(
        service_mod, "build_static_profile", lambda *a, **k: profile
    )
    return profile


class FakeDevice:
    """DeviceManager mínimo: sem adb/Frida, com resultados determinísticos."""

    def __init__(self, serial: str = "SER1"):
        self.device_id = serial
        self.frida_port = 27999
        self.baseline = {"available": False, "reason": "mock"}
        self._logcat_available = False

    def connect_adb(self):
        return True

    def get_device_info(self):
        return {
            "serial": self.device_id,
            "model": "Pixel 7",
            "android_version": "14",
            "sdk": "34",
            "abi": "arm64-v8a",
        }

    def setup_frida_server(self):
        return True

    def start_logcat_capture(self):
        return False

    def stop_logcat_capture(self):
        return None

    def logcat_mark(self):
        return 0

    def run_app_baseline(self, package, window=5):
        return self.baseline

    def run_shell(self, command, timeout=20):
        return {"ok": True, "rc": 0, "stdout": "", "stderr": ""}

    def spawn_app(self, package, resume=True):
        return object()

    def get_app_pid(self, package):
        return 123

    def resume_app(self):
        return None

    def is_app_alive(self, pid):
        return True

    def remove_frida_server(self):
        return None

    def _detect_abi(self):
        return "arm64-v8a"


def _fake_checks(svc):
    svc.reporter.collect(
        "anti_root",
        {
            "is_rooted": False,
            "evaluated_vectors": ["su"],
            "positive_vectors": [],
            "protection_detected": True,
            "bypass_successful": True,
        },
    )


def _factory(store):
    def build(config, session_store, resume):
        if resume:
            return RaspilotService.resume(
                config, store=session_store, device=FakeDevice()
            )
        return RaspilotService.create(
            config, store=session_store, device=FakeDevice()
        )

    return build


def test_iniciar_e_aguardar_com_service_mockado(tmp_path, monkeypatch):
    monkeypatch.setattr(RaspilotService, "_run_checks", _fake_checks)
    store = SessionStore(str(tmp_path / "sessions"))
    tools = RaspilotTools(
        store=store, service_factory=_factory(store), run_timeout=30
    )

    started = tools.iniciar_avaliacao(
        "com.example.app", device_id="SER1", stage="full"
    )
    assert started["status"] == "running"
    assert started["device"] == "SER1"
    assert started["session_id"]

    final = tools.aguardar(started["session_id"], timeout=20)
    assert final["status"] == "succeeded"
    assert final["session_id"] == started["session_id"]
    assert final["device"]["serial"] == "SER1"
    assert final["checks"]["anti_root"]["outcome"] == "ok"
    assert final["report_json"].endswith("report.json")
    assert final["summary_json"].endswith("summary.json")
    assert final["error_code"] is None


def test_iniciar_exige_device_explicito(tmp_path, monkeypatch):
    monkeypatch.delenv("RASPILOT_DEVICE", raising=False)
    tools = RaspilotTools(store=SessionStore(str(tmp_path / "sessions")))
    with pytest.raises(ToolDeviceRequired):
        tools.iniciar_avaliacao("com.example.app")


def test_iniciar_rejeita_stage_bypass_e_check_desconhecido(tmp_path):
    tools = RaspilotTools(
        store=SessionStore(str(tmp_path / "sessions")), device_id="SER1"
    )
    with pytest.raises(ToolError) as excinfo:
        tools.iniciar_avaliacao("com.example.app", stage="bypass")
    assert "bypass" in str(excinfo.value)

    with pytest.raises(ToolError):
        tools.iniciar_avaliacao(
            "com.example.app", stage="full", skip=["nao_existe"]
        )


def test_run_check_uses_config_device_when_state_has_none(tmp_path):
    """Device da sessão: ``state.device`` → ``state.config['device_id']``."""
    store = SessionStore(str(tmp_path / "sessions"))
    state = store.create(
        "com.example.app", {"device_id": "SER-CONFIG"}
    )
    state.status = "succeeded"
    store.save(state)

    captured = {}

    class StubService:
        def __init__(self, config, loaded):
            self.config = config
            self.state = loaded

        def run_check(self, check, mode=None):
            captured["config"] = self.config
            return {}

    def factory(config, session_store, resume):
        assert resume is True
        return StubService(
            config, session_store.load(config.session_id)
        )

    tools = RaspilotTools(store=store, service_factory=factory, device_id="IGNORED")
    tools.executar_check(state.session_id, "anti_root")
    assert captured["config"].device_id == "SER-CONFIG"


def test_run_check_requires_device_from_state(tmp_path):
    """Sem state.device e sem config.device_id, falha com device_required."""
    store = SessionStore(str(tmp_path / "sessions"))
    state = store.create("com.example.app")
    state.status = "succeeded"
    store.save(state)
    tools = RaspilotTools(store=store, device_id="SER1")

    with pytest.raises(ToolDeviceRequired):
        tools.executar_check(state.session_id, "anti_root")


def test_run_check_validates_mode_enum(tmp_path):
    store = SessionStore(str(tmp_path / "sessions"))
    state = store.create("com.example.app")
    state.status = "succeeded"
    store.save(state)
    tools = RaspilotTools(store=store, device_id="SER1")

    with pytest.raises(ToolError) as excinfo:
        tools.executar_check(state.session_id, "anti_root", mode="turbo")
    assert excinfo.value.code == "invalid_argument"


def test_repack_validates_variants_enum(tmp_path):
    store = SessionStore(str(tmp_path / "sessions"))
    state = store.create("com.example.app")
    state.device = {"serial": "SER1"}
    state.status = "succeeded"
    store.save(state)
    tools = RaspilotTools(store=store, device_id="SER1")

    with pytest.raises(ToolError) as excinfo:
        tools.testar_repack(state.session_id, variants=["inexistente"])
    assert excinfo.value.code == "invalid_argument"
    assert "variantes" in str(excinfo.value)


def test_get_report_applies_computed_timeout(tmp_path, monkeypatch):
    store = SessionStore(str(tmp_path / "sessions"))
    state = store.create("com.example.app")
    report = store.write_json(state, "report.json", {"summary": {}})
    state.reports = {"report_json": str(report)}
    store.save(state)
    tools = RaspilotTools(store=store, device_id="SER1")

    class StuckExecutor:
        def submit(self, *_args, **_kwargs):
            return Future()

    monkeypatch.setattr(tools, "_executor", StuckExecutor())
    with pytest.raises(ToolTimeout):
        tools.obter_relatorio(state.session_id, timeout=0.05)


def test_status_e_listar_sessoes(tmp_path):
    store = SessionStore(str(tmp_path / "sessions"))
    state = store.create("com.example.app")
    tools = RaspilotTools(store=store, device_id="SER1")

    payload = tools.status(state.session_id)
    assert payload["status"] == "pending"
    listed = tools.listar_sessoes()
    assert listed["total"] == 1
    assert listed["sessions"][0]["session_id"] == state.session_id

    with pytest.raises(ToolNotFound):
        tools.status("nao-existe")


def test_cancelar_sessao_pendente(tmp_path):
    store = SessionStore(str(tmp_path / "sessions"))
    state = store.create("com.example.app")
    tools = RaspilotTools(store=store, device_id="SER1")

    result = tools.cancelar(state.session_id)
    assert result["cancel_requested"] is True
    assert store.load(state.session_id).cancel_requested is True


def test_aguardar_timeout(tmp_path):
    store = SessionStore(str(tmp_path / "sessions"))
    state = store.create("com.example.app")
    state.status = "running"
    state.progress = {"pid": os.getpid(), "heartbeat_at": state.updated_at}
    store.save(state)
    tools = RaspilotTools(store=store, device_id="SER1")

    with pytest.raises(ToolTimeout):
        tools.aguardar(state.session_id, timeout=0.2, poll=0.05)


def test_relatorio_json_summary_e_paths(tmp_path):
    store = SessionStore(str(tmp_path / "sessions"))
    state = store.create("com.example.app")
    doc = {"metadata": {"session_id": state.session_id}, "summary": {}}
    summary = {"anti_root": {"status": "OK"}}
    report_json = store.write_json(state, "report.json", doc)
    summary_json = store.write_json(state, "summary.json", summary)
    state.reports = {
        "report_json": str(report_json),
        "summary_json": str(summary_json),
    }
    store.save(state)
    tools = RaspilotTools(store=store, device_id="SER1")

    payload = tools.obter_relatorio(state.session_id)
    assert payload["document"]["metadata"]["session_id"] == state.session_id
    assert tools.obter_resumo(state.session_id)["document"] == summary
    paths = tools.obter_relatorio(state.session_id, format="paths")
    assert paths["reports"]["summary_json"] == str(summary_json)

    with pytest.raises(ToolError):
        tools.obter_relatorio(state.session_id, format="xml")

    fresh = store.create("com.example.outro")
    with pytest.raises(ToolInvalidState):
        tools.obter_relatorio(fresh.session_id, format="summary")


def test_repack_em_duas_etapas_e_token_de_uso_unico(tmp_path):
    store = SessionStore(str(tmp_path / "sessions"))
    config = RunConfig(
        package="com.example.app",
        device_id="SER1",
        stage="basic",
        output_dir=str(tmp_path / "out"),
        state_dir=str(tmp_path / "sessions"),
    )
    svc = RaspilotService.create(config, store=store, device=FakeDevice())
    svc.state.device = {"serial": "SER1"}
    svc.state.status = "succeeded"
    store.save(svc.state)
    tools = RaspilotTools(
        store=store, service_factory=_factory(store), device_id="SER1"
    )

    planning = tools.testar_repack(svc.state.session_id, variants=["dex"])
    assert planning["status"] == "confirmation_required"
    assert planning["destructive"] is True
    token = planning["confirmation_token"]
    assert token

    with pytest.raises(ToolConfirmationRequired):
        tools.testar_repack(svc.state.session_id, confirmation="token-errado")

    # O token continua pendente após uma tentativa inválida.
    state = store.load(svc.state.session_id)
    payload = store.confirm_action(
        state, token, action="repack", device="SER1"
    )
    assert payload["variants"] == ["dex"]
    assert payload["destructive"] is True

    with pytest.raises(SessionConfirmationError):
        store.confirm_action(state, token, action="repack", device="SER1")


def test_repack_executa_apos_confirmacao(tmp_path, monkeypatch):
    import checks.tamper_repack as repack_mod

    class FakeRepack:
        def __init__(self, *args, **kwargs):
            self.kwargs = kwargs

        def run(self):
            return {
                "tamper_detected": True,
                "bypass_successful": False,
                "probe_method": "repack",
                "variants": ["dex"],
                "skipped_reason": None,
            }

    monkeypatch.setattr(repack_mod, "RepackTester", FakeRepack)

    store = SessionStore(str(tmp_path / "sessions"))
    config = RunConfig(
        package="com.example.app",
        device_id="SER1",
        stage="basic",
        output_dir=str(tmp_path / "out"),
        state_dir=str(tmp_path / "sessions"),
    )
    svc = RaspilotService.create(config, store=store, device=FakeDevice())
    svc.state.device = {"serial": "SER1"}
    svc.state.status = "succeeded"
    store.save(svc.state)
    tools = RaspilotTools(
        store=store, service_factory=_factory(store), device_id="SER1"
    )

    plan = tools.testar_repack(svc.state.session_id, variants=["dex"])
    result = tools.testar_repack(
        svc.state.session_id,
        confirmation=plan["confirmation_token"],
        timeout=30,
    )

    assert result["status"] == "succeeded"
    # O ``outcome`` espelha o status do relatório; este probe específico
    # é reportado como SKIP (observação dinâmica inconclusiva).
    assert result["checks"]["anti_tampering"]["outcome"] == "skipped"
    assert result["checks"]["anti_tampering"]["status"] == "SKIP"
    assert result["reports"]["report_json"]
    assert result["summary"]["anti_tampering"]["probe_method"] == "repack"
    assert result["summary"]["anti_tampering"]["bypass"]["method"] == "repack"
    assert result["reports"]["last_run_json"]
    assert store.load(svc.state.session_id).pending_action is None


def test_safe_call_devolve_codigo_estavel():
    def explode():
        raise ToolNotFound("sumiu")

    payload = safe_call(explode)
    assert payload["ok"] is False
    assert payload["code"] == "session_not_found"
    assert "sumiu" in payload["message"]


def test_run_cancelled_maps_to_cancelled_code():
    from service import RunCancelled

    payload = safe_call(lambda: (_ for _ in ()).throw(RunCancelled("parou")))
    assert payload["ok"] is False
    assert payload["code"] == "cancelled"


def test_resume_applies_secret_sidecar_without_exposing_it(tmp_path):
    store = SessionStore(str(tmp_path / "sessions"))
    config = RunConfig(
        package="com.example.app",
        device_id="SER1",
        stage="basic",
        output_dir=str(tmp_path / "out"),
        state_dir=str(tmp_path / "sessions"),
        tamper_key_pass="chave-sidecar",
        tamper_store_pass="store-sidecar",
    )
    svc = RaspilotService.create(config, store=store)
    sid = svc.state.session_id

    resumed_config = RunConfig(
        package="com.example.app",
        state_dir=str(tmp_path / "sessions"),
        session_id=sid,
    )
    resumed = RaspilotService.resume(resumed_config, store=store)
    assert resumed.config.tamper_key_pass == "chave-sidecar"
    assert resumed.config.tamper_store_pass == "store-sidecar"
    raw = (Path(svc.state.directory) / "session.json").read_text(
        encoding="utf-8"
    )
    assert "chave-sidecar" not in raw
    assert "store-sidecar" not in raw


def test_iniciar_avaliacao_falha_sem_droid_asc(tmp_path, monkeypatch):
    """MCP também falha rápido sem Droid ASC, com código estável."""
    from checks.static import engine as engine_mod

    monkeypatch.setattr(engine_mod, "asc_available", lambda: False)
    tools = RaspilotTools(
        store=SessionStore(str(tmp_path / "sessions")), device_id="SER1"
    )
    with pytest.raises(ToolError) as excinfo:
        tools.iniciar_avaliacao("com.example.app", stage="full")
    assert excinfo.value.code == "asc_unavailable"
    assert "droidasc" in str(excinfo.value)
    assert "requirements.txt" in str(excinfo.value)


def test_per_check_bypass_requires_detect_phase(tmp_path):
    """MCP não pode rodar bypass SSL numa sessão sem detecção prévia."""
    store = SessionStore(str(tmp_path / "sessions"))
    state = store.create("com.example.app")
    state.device = {"serial": "SER1"}
    state.status = "succeeded"
    store.save(state)
    tools = RaspilotTools(store=store, device_id="SER1")
    with pytest.raises(ToolError) as excinfo:
        tools.executar_check(
            state.session_id, "ssl_pinning", mode="bypass"
        )
    assert excinfo.value.code == "invalid_session_state"
    assert "basic" in str(excinfo.value) or "full" in str(excinfo.value)


def test_mcp_timeout_requests_cooperative_cancel(tmp_path):
    import threading
    import time

    store = SessionStore(str(tmp_path / "sessions"))
    state = store.create("com.example.app")
    state.device = {"serial": "SER1"}
    state.status = "succeeded"
    store.save(state)
    release = threading.Event()
    calls = {"cancel": 0}

    class StubService:
        def __init__(self, config, loaded):
            self.config = config
            self.state = loaded

        def run_check(self, check, mode=None):
            release.wait(5)
            return {}

        def request_cancel(self):
            calls["cancel"] += 1

    def factory(config, session_store, resume):
        return StubService(config, session_store.load(config.session_id))

    tools = RaspilotTools(
        store=store,
        service_factory=factory,
        device_id="SER1",
        run_timeout=5,
    )
    try:
        with pytest.raises(ToolTimeout):
            tools.executar_check(state.session_id, "anti_root", timeout=0.05)
        assert calls["cancel"] == 1
    finally:
        release.set()


def test_aguardar_clamps_poll_interval(tmp_path, monkeypatch):
    import sessions as sessions_mod

    store = SessionStore(str(tmp_path / "sessions"))
    state = store.create("com.example.app")
    state.status = "succeeded"
    store.save(state)
    captured = {}

    def fake_wait(store_arg, session_id, timeout, poll):
        captured["poll"] = poll
        return store_arg.load(session_id)

    monkeypatch.setattr(sessions_mod, "wait_for_status", fake_wait)
    tools = RaspilotTools(store=store, device_id="SER1")
    tools.aguardar(state.session_id, timeout=0.1, poll=0.00001)
    assert captured["poll"] >= 0.05
    tools.aguardar(state.session_id, timeout=0.1, poll=9999)
    assert captured["poll"] <= 5.0


def test_generate_report_tool_regenerates_without_device(tmp_path, monkeypatch):
    store = SessionStore(str(tmp_path / "sessions"))
    state = store.create("com.example.app")
    state.status = "succeeded"
    state.results = {"anti_root": {
        "is_rooted": False, "protection_detected": True,
        "bypass_successful": True,
    }}
    state.device = {"serial": "SER1"}
    store.save(state)
    tools = RaspilotTools(store=store, device_id="SER1")
    payload = tools.gerar_relatorio(state.session_id, write_html=False)
    assert payload["generated"] is True
    assert Path(payload["reports"]["report_json"]).is_file()
    assert payload["reports"].get("report_html") is None
