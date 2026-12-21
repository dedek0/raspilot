"""Testes da camada de sessão e da retomada por etapas (fase 3)."""

from __future__ import annotations

import json
import logging
import os
import shutil
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

import main as mainmod
import service as service_mod
import sessions as sessions_mod
from service import RaspilotService, RunConfig, RunCancelled, SessionStateError
from sessions import (
    SessionBusy,
    SessionConfirmationError,
    SessionError,
    SessionNotFound,
    SessionStore,
)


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
    """DeviceManager mínimo para o serviço, sem adb/Frida reais."""

    def __init__(self, serial: str = "SER1"):
        self.device_id = serial
        self.frida_port = 27999
        self.baseline = {"available": False, "reason": "mock"}
        self._logcat_available = False
        self.shell_calls = []

    def connect_adb(self):
        return True

    def get_device_info(self):
        return {
            "serial": self.device_id,
            "model": "Pixel 7",
            "android_version": "14",
            "sdk": "34",
            "abi": "arm64-v8a",
            "is_rooted_shell": False,
            "root_via_su": False,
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
        self.shell_calls.append(command)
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


def _config(tmp_path, **kwargs):
    defaults = dict(
        package="com.example.app",
        output_dir=str(tmp_path / "out"),
        hook_method="frida",
        emulator_method="frida",
        window=1,
    )
    defaults.update(kwargs)
    return RunConfig(**defaults)


def _fake_results(svc):
    """Substitui o pipeline por resultados determinísticos."""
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
    svc.reporter.collect(
        "anti_frida",
        {
            "vulnerable": True,
            "frida_present": True,
            "app_detection": {"detected": False},
        },
    )


# ----------------------------------------------------------------------
# Store
# ----------------------------------------------------------------------
def test_store_lifecycle_and_atomic_session_json(tmp_path):
    store = SessionStore(str(tmp_path / "sessions"))
    state = store.create("com.example.app", {"mode": "bypass"})

    path = Path(state.directory) / "session.json"
    assert path.is_file()
    doc = json.loads(path.read_text(encoding="utf-8"))
    assert doc["session_id"] == state.session_id
    assert doc["schema_version"] == sessions_mod.SESSION_SCHEMA

    loaded = store.load(state.session_id)
    assert loaded.package == "com.example.app"
    assert loaded.config["mode"] == "bypass"
    assert [item.session_id for item in store.list()] == [state.session_id]

    with pytest.raises(SessionNotFound):
        store.load("nao-existe")


def test_path_uses_loaded_directory_not_session_id(tmp_path):
    """Gravar uma sessão usa ``state.directory``, não o ID original."""
    store = SessionStore(str(tmp_path / "sessions"))
    state = store.create("com.example.app")
    original = Path(state.directory) / "session.json"
    original_text = original.read_text(encoding="utf-8")

    renamed = tmp_path / "sessions" / "renamed_copy"
    renamed.mkdir()
    (renamed / "checks").mkdir()
    state.directory = str(renamed)
    state.results = {"anti_root": {"is_rooted": False}}
    store.save(state)

    assert (renamed / "session.json").is_file()
    assert (renamed / "meta.json").is_file()
    # O diretório antigo não recebeu o novo resultado.
    assert original.read_text(encoding="utf-8") == original_text


def test_load_rejects_id_directory_mismatch(tmp_path):
    """Um session.json copiado para outro nome não é aceito silenciosamente."""
    store = SessionStore(str(tmp_path / "sessions"))
    state = store.create("com.example.app")
    copied = store.root / "sessao_copiada"
    shutil.copytree(state.directory, copied)

    with pytest.raises(SessionError, match="ID"):
        store.load("sessao_copiada")
    # A cópia inválida também não aparece na listagem.
    assert [item.session_id for item in store.list()] == [state.session_id]


def test_prune_keeps_recent_pending_session(tmp_path):
    """Retenção não apaga uma sessão pending recém-criada por outro processo."""
    store = SessionStore(str(tmp_path / "sessions"), keep=100)
    old = store.create("com.example.old")
    pending = store.create("com.example.pending")
    newest = store.create("com.example.newest")

    old.status = "succeeded"
    old.updated_at = (
        datetime.now(timezone.utc) - timedelta(hours=1)
    ).isoformat()
    pending.status = "pending"
    pending.updated_at = datetime.now(timezone.utc).isoformat()
    newest.status = "succeeded"
    newest.updated_at = datetime.now(timezone.utc).isoformat()
    for item in (old, pending, newest):
        store.write_json(item, "session.json", item.to_dict())
        store._write_meta(item)

    store.keep = 2
    removed = store.prune()
    remaining = {item.session_id for item in store.list()}
    assert pending.session_id in remaining
    assert newest.session_id in remaining
    assert removed == [old.session_id]


def test_prune_keeps_last_15(tmp_path, monkeypatch):
    clock = {"value": 0}

    def fake_now():
        clock["value"] += 1
        return f"2026-01-01T00:00:{clock['value']:02d}+00:00"

    monkeypatch.setattr(sessions_mod, "_now", fake_now)
    store = SessionStore(str(tmp_path / "sessions"), keep=15)
    ids = [store.create("com.example.app").session_id for _ in range(20)]

    remaining = {item.session_id for item in store.list()}
    assert len(remaining) == 15
    assert not remaining & set(ids[:5])
    assert set(ids[-15:]) <= remaining


def test_lock_is_exclusive_per_device(tmp_path):
    store = SessionStore(str(tmp_path / "sessions"))
    with store.lock("device:SER1"):
        with pytest.raises(SessionBusy):
            with store.lock("device:SER1"):
                pass
    # Liberado, pode ser reutilizado.
    with store.lock("device:SER1"):
        pass


def test_resources_catalog_uses_stable_uris(tmp_path):
    store = SessionStore(str(tmp_path / "sessions"))
    state = store.create("com.example.app")
    state.results = {"anti_root": {}}
    resources = store.resources(state)
    base = f"raspilot://sessions/{state.session_id}"
    assert "raspilot://sessions" in resources
    assert f"{base}/report.json" in resources
    assert f"{base}/static.json" in resources
    assert f"{base}/checks/anti_root.json" in resources


# ----------------------------------------------------------------------
# Serviço
# ----------------------------------------------------------------------
def test_static_stage_persists_profile_and_apk_identity(tmp_path, monkeypatch):
    profile = {
        "available": True,
        "engine": "builtin",
        "apk": {"sha256": "abc123", "names": ["base.apk"]},
        "summary": {"vectors": {}},
    }
    monkeypatch.setattr(
        service_mod, "build_static_profile", lambda *a, **k: profile
    )
    config = _config(tmp_path, stage="static", apk="/tmp/app.apk")
    store = SessionStore(str(tmp_path / "sessions"))
    svc = RaspilotService.create(config, store=store)
    result = svc.run_static()

    assert result.profile == profile
    state = store.load(svc.state.session_id)
    assert state.stage == "static"
    assert state.static == profile
    assert state.apk["sha256"] == "abc123"
    session_dir = Path(state.directory)
    assert json.loads((session_dir / "static.json").read_text()) == profile


def test_legacy_session_is_refused_on_resume(tmp_path):
    store = SessionStore(str(tmp_path / "sessions"))
    state = store.create("com.example.app")
    for legacy in ("detect", "bypass"):
        state.stage = legacy
        state.status = "succeeded"
        store.save(state)
        config = _config(tmp_path, stage="basic", session_id=state.session_id)
        with pytest.raises(SessionStateError, match="redesenho"):
            RaspilotService.resume(config, store=store, device=FakeDevice())


def test_resume_uses_saved_static_profile(tmp_path, monkeypatch):
    store = SessionStore(str(tmp_path / "sessions"))
    state = store.create("com.example.app")
    state.stage = "static"
    state.static = {
        "available": True,
        "apk": {"sha256": "same"},
        "summary": {"vectors": {}},
    }
    store.save(state)

    monkeypatch.setattr(
        service_mod,
        "build_static_profile",
        lambda *a, **k: pytest.fail("não deveria refazer o estático"),
    )
    monkeypatch.setattr(service_mod, "apk_digest", lambda paths: "same")
    config = _config(
        tmp_path, stage="basic", apk="/tmp/app.apk",
        session_id=state.session_id,
    )
    svc = RaspilotService.resume(config, store=store, device=FakeDevice())
    svc._ensure_static_current()
    assert svc.static_profile == state.static


def test_apk_change_invalidates_dynamic_results(tmp_path, monkeypatch):
    store = SessionStore(str(tmp_path / "sessions"))
    state = store.create("com.example.app")
    state.stage = "basic"
    state.static = {
        "available": True,
        "apk": {"sha256": "old"},
        "summary": {"vectors": {}},
    }
    state.results = {"anti_root": {"is_rooted": False}}
    store.save(state)

    new_profile = {
        "available": True,
        "apk": {"sha256": "new"},
        "summary": {"vectors": {}},
    }
    monkeypatch.setattr(service_mod, "apk_digest", lambda paths: "new")
    monkeypatch.setattr(
        service_mod, "build_static_profile", lambda *a, **k: new_profile
    )
    config = _config(
        tmp_path, stage="basic", apk="/tmp/app.apk",
        session_id=state.session_id,
    )
    svc = RaspilotService.resume(config, store=store, device=FakeDevice())
    svc._ensure_static_current()

    assert svc.static_profile == new_profile
    assert svc.state.results == {}
    assert svc.state.stage == "basic"
    assert svc.state.invalidations


def test_detect_then_bypass_resumes_without_static(tmp_path, monkeypatch):
    state = SessionStore(str(tmp_path / "sessions")).create("com.example.app")
    store = SessionStore(str(tmp_path / "sessions"))
    state.stage = "static"
    state.static = {
        "available": True,
        "apk": {"sha256": "same"},
        "summary": {"vectors": {}},
    }
    store.save(state)

    monkeypatch.setattr(
        service_mod,
        "build_static_profile",
        lambda *a, **k: pytest.fail("não deveria refazer o estático"),
    )
    monkeypatch.setattr(
        RaspilotService, "_static_matches_device", lambda self: True
    )

    def fake_checks(svc):
        svc.reporter.collect(
            "anti_root",
            {"mode": svc.config.mode, "is_rooted": False,
             "evaluated_vectors": [], "positive_vectors": []},
        )

    monkeypatch.setattr(RaspilotService, "_run_checks", fake_checks)

    config = _config(
        tmp_path, stage="basic", session_id=state.session_id,
    )
    svc = RaspilotService.resume(config, store=store, device=FakeDevice())
    svc.run_detection()
    assert svc.state.stage == "basic"
    assert svc.state.results["anti_root"]["mode"] == "detect"

    svc.run_bypass()
    assert svc.state.stage == "basic"
    assert svc.state.results["anti_root"]["mode"] == "bypass"
    assert not svc.state.invalidations


def test_cli_static_then_basic_reuses_saved_static(tmp_path, monkeypatch):
    """Fluxo CLI real: static → basic sem refazer o estático."""
    apk = tmp_path / "app.apk"
    apk.write_bytes(b"apk")
    profile = {
        "available": True,
        "engine": "builtin",
        "apk": {"sha256": "same"},
        "summary": {"vectors": {}},
    }
    monkeypatch.setattr(
        service_mod, "build_static_profile", lambda *a, **k: profile
    )
    monkeypatch.setattr(
        service_mod, "DeviceManager", lambda **kwargs: FakeDevice()
    )
    monkeypatch.setattr(
        RaspilotService, "_run_checks",
        lambda self: _fake_results(self),
    )

    out = tmp_path / "out"
    rc = mainmod.main([
        "--package", "com.example.app",
        "--stage", "static", "--apk", str(apk),
        "--output-dir", str(out),
    ])
    assert rc == 0
    state = SessionStore().list()[0]

    common = [
        "--session", state.session_id,
        "--output-dir", str(out),
        "--hook-method", "frida", "--emulator-method", "frida",
    ]
    assert mainmod.main(["--stage", "basic", *common]) == 0
    assert store_stage(state.session_id) == "basic"
    final = SessionStore().load(state.session_id)
    assert final.stage == "basic"
    assert set(final.results) == {"anti_root", "anti_frida"}
    assert not final.invalidations


def store_stage(session_id: str) -> str:
    """Atalho de teste para a etapa persistida."""
    return SessionStore().load(session_id).stage


def test_full_run_persists_session_and_report(tmp_path, monkeypatch):
    monkeypatch.setattr(RaspilotService, "_run_checks", _fake_results)
    config = _config(tmp_path, stage="full")
    store = SessionStore(str(tmp_path / "sessions"))
    svc = RaspilotService.create(
        config, store=store, device=FakeDevice()
    )
    result = svc.run_dynamic()

    state = store.load(state_id := svc.state.session_id)
    session_dir = Path(state.directory)
    assert state.stage == "full"
    assert state.status == "succeeded"
    assert state.device["serial"] == "SER1"
    assert set(state.results) == {"anti_root", "anti_frida"}
    assert (session_dir / "report.json").is_file()
    assert (session_dir / "summary.json").is_file()
    assert (session_dir / "report.html").is_file()
    assert (session_dir / "checks" / "anti_root.json").is_file()
    assert state.reports["report_json"].endswith("report.json")
    assert result.json_path and Path(result.json_path).is_file()
    assert state_id


def test_json_only_run_clears_stale_html_bookkeeping(tmp_path, monkeypatch):
    """``--json-only`` não anuncia ``report_html``/``last_run_html`` antigos."""
    monkeypatch.setattr(RaspilotService, "_run_checks", _fake_results)
    store = SessionStore(str(tmp_path / "sessions"))
    svc = RaspilotService.create(
        _config(tmp_path, stage="full", json_only=True),
        store=store,
        device=FakeDevice(),
    )
    stale = Path(svc.state.directory) / "report.html"
    stale.write_text("antigo", encoding="utf-8")
    svc.state.reports = {
        "report_html": str(stale),
        "last_run_html": str(tmp_path / "out" / "antigo.html"),
    }
    store.save(svc.state)

    result = svc.run_dynamic()
    saved = store.load(svc.state.session_id)
    assert result.html_path == ""
    assert "report_html" not in saved.reports
    assert "last_run_html" not in saved.reports
    assert saved.reports["last_run_json"] == result.json_path
    assert not stale.exists()


def test_static_rerun_after_apk_change_keeps_full_stage_and_clears_reports(
    tmp_path, monkeypatch
):
    """Refazer o estático com outro APK não regride ``full`` nem deixa lixo."""
    profiles = {
        "current": {
            "available": True,
            "engine": "builtin",
            "apk": {"sha256": "old"},
            "summary": {"vectors": {}},
        }
    }
    monkeypatch.setattr(
        service_mod, "build_static_profile", lambda *a, **k: profiles["current"]
    )
    store = SessionStore(str(tmp_path / "sessions"))
    svc = RaspilotService.create(
        _config(tmp_path, stage="static", apk="/tmp/app.apk"),
        store=store,
        device=FakeDevice(),
    )
    svc.run_static()
    sid = svc.state.session_id

    state = store.load(sid)
    state.stage = "full"
    state.results = {"anti_root": {"is_rooted": False}}
    state.reports = {
        "report_json": str(store.write_json(state, "report.json", {})),
        "summary_json": str(store.write_json(state, "summary.json", {})),
        "report_html": str(store.write_text(state, "report.html", "old")),
        "static_json": str(store.write_json(state, "static.json", {})),
    }
    store.write_json(state, "checks/anti_root.json", {"is_rooted": False})
    store.save(state)
    svc.state = state

    profiles["current"] = {
        "available": True,
        "engine": "builtin",
        "apk": {"sha256": "new"},
        "summary": {"vectors": {}},
    }
    svc.run_static()
    final = store.load(sid)
    session_dir = Path(final.directory)

    assert final.stage == "full"
    assert final.results == {}
    assert final.invalidations
    assert set(final.reports) == {"static_json"}
    assert not (session_dir / "report.json").exists()
    assert not (session_dir / "report.html").exists()
    assert not (session_dir / "summary.json").exists()
    assert list((session_dir / "checks").glob("*.json")) == []
    # O static.json é o novo perfil, não o antigo.
    assert json.loads((session_dir / "static.json").read_text())["apk"][
        "sha256"
    ] == "new"


def test_old_errors_do_not_poison_successful_run(tmp_path, monkeypatch):
    store = SessionStore(str(tmp_path / "sessions"))
    state = store.create("com.example.app")
    state.errors = [{
        "check": "anti_root",
        "error": "falha antiga",
        "code": "check_error",
        "timestamp": "2026-01-01T00:00:00+00:00",
    }]
    state.status = "failed"
    store.save(state)

    monkeypatch.setattr(RaspilotService, "_run_checks", _fake_results)
    config = _config(tmp_path, stage="full", session_id=state.session_id)
    svc = RaspilotService.resume(config, store=store, device=FakeDevice())
    svc.run_dynamic()

    saved = store.load(state.session_id)
    payload = store.status_payload(saved)
    assert saved.status == "succeeded"
    assert payload["error_code"] is None
    assert payload["errors"] == []


def test_status_payload_filters_errors_from_previous_run(tmp_path):
    store = SessionStore(str(tmp_path / "sessions"))
    state = store.create("com.example.app")
    state.status = "succeeded"
    state.errors = [{
        "check": "anti_frida",
        "error": "antiga",
        "code": "check_error",
        "timestamp": "2026-01-01T00:00:00+00:00",
    }]
    state.progress = {"run_id": "run-atual"}
    store.save(state)

    payload = store.status_payload(store.load(state.session_id))
    assert payload["errors"] == []
    assert payload["error_code"] is None


def test_resume_refreshes_state_config_for_mcp_reuse(tmp_path):
    store = SessionStore(str(tmp_path / "sessions"))
    svc = RaspilotService.create(
        _config(tmp_path, stage="basic", window=1), store=store
    )
    sid = svc.state.session_id

    resumed = RaspilotService.resume(
        _config(
            tmp_path,
            stage="basic",
            session_id=sid,
            window=9,
            js_runtime="v8",
        ),
        store=store,
    )
    saved = store.load(sid)
    assert saved.config["window"] == 9
    assert saved.config["js_runtime"] == "v8"
    assert saved.config["package"] == "com.example.app"
    assert saved.metadata["config_synced_at"]
    # Campos de identidade não são sobrescritos pela configuração.
    assert saved.session_id == sid


def test_cancel_request_is_not_cleared_by_one_shot_run(tmp_path):
    store = SessionStore(str(tmp_path / "sessions"))
    state = store.create("com.example.app")
    state.stage = "basic"
    state.status = "pending"
    state.results = {"anti_root": {"is_rooted": False}}
    store.save(state)
    assert store.request_cancel(state) is True
    state.status = "succeeded"
    store.save(state)

    svc = RaspilotService.resume(
        _config(tmp_path, stage="basic", session_id=state.session_id),
        store=store,
        device=FakeDevice(),
    )
    with pytest.raises(RunCancelled):
        svc.run_check("anti_frida")

    saved = store.load(state.session_id)
    assert saved.results == {"anti_root": {"is_rooted": False}}
    assert saved.cancel_requested is True
    assert saved.status == "succeeded"


def test_run_repack_refuses_cancelled_session_without_consuming_token(
    tmp_path, monkeypatch
):
    store = SessionStore(str(tmp_path / "sessions"))
    state = store.create("com.example.app")
    state.device = {"serial": "SER1"}
    store.request_cancel(state)
    state.status = "succeeded"
    store.save(state)
    pending = store.request_action(
        state, "repack", {"variants": ["dex"]}, device="SER1"
    )

    monkeypatch.setattr(
        RaspilotService,
        "_run_repack",
        lambda *a, **k: pytest.fail("repack não deveria executar"),
    )
    svc = RaspilotService.resume(
        _config(tmp_path, stage="basic", session_id=state.session_id),
        store=store,
        device=FakeDevice(),
    )
    with pytest.raises(RunCancelled):
        svc.run_repack(pending["token"], variants=["dex"])
    assert store.load(state.session_id).pending_action is not None


def test_run_static_refuses_cancelled_session(tmp_path, monkeypatch):
    monkeypatch.setattr(
        service_mod,
        "build_static_profile",
        lambda *a, **k: pytest.fail("não deveria analisar sessão cancelada"),
    )
    store = SessionStore(str(tmp_path / "sessions"))
    state = store.create("com.example.app")
    store.request_cancel(state)
    svc = RaspilotService.resume(
        _config(
            tmp_path,
            stage="static",
            apk="/tmp/app.apk",
            session_id=state.session_id,
        ),
        store=store,
        device=FakeDevice(),
    )
    with pytest.raises(RunCancelled):
        svc.run_static()
    assert store.load(state.session_id).status == "pending"
    assert store.load(state.session_id).cancel_requested is True


def test_report_stage_regenerates_without_device(tmp_path, monkeypatch):
    monkeypatch.setattr(RaspilotService, "_run_checks", _fake_results)
    config = _config(tmp_path, stage="full")
    store = SessionStore(str(tmp_path / "sessions"))
    svc = RaspilotService.create(
        config, store=store, device=FakeDevice()
    )
    svc.run_dynamic()
    state = store.load(svc.state.session_id)
    original = json.loads(
        (Path(state.directory) / "report.json").read_text(encoding="utf-8")
    )

    # Serviço sem device algum, só com o estado salvo.
    report_config = _config(tmp_path, stage="report", session_id=state.session_id)
    report_svc = RaspilotService.resume(report_config, store=store)
    result = report_svc.generate_report()

    assert Path(result.json_path).is_file()
    assert Path(result.html_path).is_file()
    doc = json.loads(Path(result.json_path).read_text(encoding="utf-8"))
    assert doc["metadata"]["package"] == "com.example.app"
    assert doc["metadata"]["timestamp"] == original["metadata"]["timestamp"]
    assert set(doc["summary"]) == {"anti_root", "anti_frida"}
    assert "static_profile" not in doc or isinstance(
        doc["static_profile"], dict
    )


def test_async_run_updates_state(tmp_path, monkeypatch):
    monkeypatch.setattr(RaspilotService, "_run_checks", _fake_results)
    config = _config(tmp_path, stage="full")
    store = SessionStore(str(tmp_path / "sessions"))
    svc = RaspilotService.create(
        config, store=store, device=FakeDevice()
    )
    future = svc.run_async()
    future.result(timeout=30)
    state = store.load(svc.state.session_id)
    assert state.status == "succeeded"
    assert state.stage == "full"


def test_run_async_marks_running_with_pid_and_heartbeat(tmp_path, monkeypatch):
    import threading

    gate = threading.Event()

    def blocked_checks(self):
        gate.wait(10)

    monkeypatch.setattr(RaspilotService, "_run_checks", blocked_checks)
    config = _config(tmp_path, stage="full")
    store = SessionStore(str(tmp_path / "sessions"))
    svc = RaspilotService.create(config, store=store, device=FakeDevice())
    future = svc.run_async()
    try:
        running = store.load(svc.state.session_id)
        assert running.status == "running"
        assert running.progress["pid"] == service_mod.os.getpid()
        assert running.progress["heartbeat_at"]
    finally:
        gate.set()
    future.result(timeout=30)


def test_second_run_async_fails_with_session_busy(tmp_path, monkeypatch):
    import threading

    gate = threading.Event()
    monkeypatch.setattr(
        RaspilotService, "_run_checks", lambda self: gate.wait(10)
    )
    config = _config(tmp_path, stage="full")
    store = SessionStore(str(tmp_path / "sessions"))
    svc = RaspilotService.create(config, store=store, device=FakeDevice())
    future = svc.run_async()
    try:
        with pytest.raises(SessionBusy):
            svc.run_async()
    finally:
        gate.set()
    future.result(timeout=30)


def test_cancel_session_before_start(tmp_path):
    store = SessionStore(str(tmp_path / "sessions"))
    state = store.create("com.example.app")
    payload = RaspilotService.cancel_session(state.session_id, store=store)
    assert payload["cancel_requested"] is True

    config = _config(tmp_path, stage="basic", session_id=state.session_id)
    svc = RaspilotService.resume(config, store=store, device=FakeDevice())
    with pytest.raises(SessionStateError, match="cancel"):
        svc._validate_stage()


def test_cancel_running_session(tmp_path, monkeypatch):
    import threading

    gate = threading.Event()
    started = threading.Event()

    def slow_checks(self):
        started.set()
        gate.wait(10)
        if self._cancel.is_set():
            raise service_mod.RunCancelled("cancelada")
        _fake_results(self)

    monkeypatch.setattr(RaspilotService, "_run_checks", slow_checks)
    config = _config(tmp_path, stage="full")
    store = SessionStore(str(tmp_path / "sessions"))
    svc = RaspilotService.create(config, store=store, device=FakeDevice())
    future = svc.run_async()
    assert started.wait(10)
    assert store.load(svc.state.session_id).status == "running"

    svc.request_cancel()
    gate.set()
    with pytest.raises(service_mod.RunCancelled):
        future.result(timeout=30)

    state = store.load(svc.state.session_id)
    assert state.status == "cancelled"
    assert state.cancel_requested is True
    assert store.status_payload(state)["error_code"] == "cancelled"


def test_same_device_fails_fast_with_session_busy(tmp_path, monkeypatch):
    monkeypatch.setattr(RaspilotService, "_run_checks", _fake_results)
    config = _config(tmp_path, stage="full")
    store = SessionStore(str(tmp_path / "sessions"))
    svc = RaspilotService.create(config, store=store, device=FakeDevice())
    with store.lock("device:SER1"):
        with pytest.raises(SessionBusy):
            svc.run_dynamic()

    state = store.load(svc.state.session_id)
    assert state.status == "failed"
    assert any(
        item.get("code") == "session_busy" for item in state.errors
    )


def test_orphan_running_session_is_interrupted(tmp_path, monkeypatch):
    monkeypatch.setattr(sessions_mod, "_pid_alive", lambda pid: False)
    store = SessionStore(str(tmp_path / "sessions"))
    state = store.create("com.example.app")
    state.status = "running"
    state.progress = {
        "pid": 424242,
        "heartbeat_at": state.updated_at,
    }
    store.save(state)

    loaded = store.load(state.session_id)
    assert loaded.status == "interrupted"
    assert loaded.progress["interrupted"] is True
    assert any(item.get("code") == "interrupted" for item in loaded.errors)
    payload = store.status_payload(loaded)
    assert payload["error_code"] == "interrupted"


def test_orphan_without_pid_uses_heartbeat(tmp_path):
    store = SessionStore(str(tmp_path / "sessions"))
    state = store.create("com.example.app")
    state.status = "running"
    old = (
        datetime.now(timezone.utc) - timedelta(hours=2)
    ).isoformat()
    state.progress = {"heartbeat_at": old}
    store.save(state)

    assert store.load(state.session_id).status == "interrupted"


def test_repack_confirmation_is_scoped_and_single_use(tmp_path):
    store = SessionStore(str(tmp_path / "sessions"))
    state = store.create("com.example.app")
    state.device = {"serial": "SER1"}
    store.save(state)

    pending = store.request_action(
        state,
        "repack",
        {"variants": ["asset"], "destructive": True},
        ttl=60,
        device="SER1",
    )
    assert pending["token"] not in {
        value
        for value in store.pending_action_payload(state).values()
        if isinstance(value, str)
    }

    with pytest.raises(SessionConfirmationError) as excinfo:
        store.confirm_action(
            state, pending["token"], action="repack", device="SER2"
        )
    assert excinfo.value.code == "confirmation_mismatch"

    # A tentativa com device errado não consumiu o token.
    payload = store.confirm_action(
        state, pending["token"], action="repack", device="SER1"
    )
    assert payload["variants"] == ["asset"]

    with pytest.raises(SessionConfirmationError) as excinfo:
        store.confirm_action(
            state, pending["token"], action="repack", device="SER1"
        )
    assert excinfo.value.code == "confirmation_required"


def test_repack_confirmation_expires(tmp_path):
    store = SessionStore(str(tmp_path / "sessions"))
    state = store.create("com.example.app")
    state.device = {"serial": "SER1"}
    pending = store.request_action(
        state, "repack", {}, ttl=-1, device="SER1"
    )
    with pytest.raises(SessionConfirmationError) as excinfo:
        store.confirm_action(
            state, pending["token"], action="repack", device="SER1"
        )
    assert excinfo.value.code == "confirmation_expired"
    assert store.load(state.session_id).pending_action is None


def test_status_payload_exposes_skip_and_error_codes(tmp_path):
    store = SessionStore(str(tmp_path / "sessions"))
    state = store.create("com.example.app")
    state.results = {
        "anti_root": {"skipped": True, "skip_reason": "sem Java"},
        "anti_frida": {"error": "falhou"},
    }
    state.skips = {"anti_root": "sem Java"}
    state.errors = [
        {
            "check": "anti_frida",
            "error": "falhou",
            "code": "check_error",
            "timestamp": "2026-01-01T00:00:00+00:00",
        }
    ]
    store.save(state)
    payload = store.status_payload(state)
    assert payload["checks"]["anti_root"]["outcome"] == "skipped"
    assert payload["checks"]["anti_frida"]["outcome"] == "error"
    assert payload["errors"][0]["code"] == "check_error"
    assert payload["error_code"] == "check_error"


def test_status_payload_outcome_follows_report_status(tmp_path):
    """Um check reportado como SKIP não aparece como ``ok`` no status."""
    store = SessionStore(str(tmp_path / "sessions"))
    state = store.create("com.example.app")
    state.results = {
        "anti_hooking": {
            "protection_detected": True,
            "bypass_successful": None,
        }
    }
    summary = store.write_json(
        state, "summary.json", {"anti_hooking": {"status": "SKIP"}}
    )
    state.reports = {"summary_json": str(summary)}
    store.save(state)

    payload = store.status_payload(store.load(state.session_id))
    assert payload["checks"]["anti_hooking"]["status"] == "SKIP"
    assert payload["checks"]["anti_hooking"]["outcome"] == "skipped"


def test_run_check_preserves_previous_results_and_stage(tmp_path, monkeypatch):
    store = SessionStore(str(tmp_path / "sessions"))
    state = store.create("com.example.app")
    state.stage = "basic"
    state.status = "succeeded"
    state.static = {
        "available": True,
        "apk": {"sha256": "same"},
        "summary": {"vectors": {}},
    }
    state.results = {"anti_root": {"is_rooted": False}}
    store.save(state)

    def fake_checks(svc):
        svc.reporter.collect(
            "anti_frida",
            {"vulnerable": True, "frida_present": True},
        )

    monkeypatch.setattr(RaspilotService, "_run_checks", fake_checks)
    monkeypatch.setattr(
        RaspilotService, "_static_matches_device", lambda self: True
    )
    config = _config(
        tmp_path,
        stage="basic",
        session_id=state.session_id,
    )
    svc = RaspilotService.resume(config, store=store, device=FakeDevice())
    payload = svc.run_check("anti_frida")

    saved = store.load(state.session_id)
    assert saved.stage == "basic"
    assert saved.results["anti_root"] == {"is_rooted": False}
    assert saved.results["anti_frida"]["vulnerable"] is True
    assert payload["check"] == "anti_frida"
    assert payload["result"]["vulnerable"] is True


# ----------------------------------------------------------------------
# Confirmação vinculada ao payload, concorrência e segredos
# ----------------------------------------------------------------------
def test_repack_token_binds_variants_and_gadget(tmp_path, monkeypatch):
    store = SessionStore(str(tmp_path / "sessions"))
    svc = RaspilotService.create(
        _config(tmp_path, stage="basic"), store=store, device=FakeDevice()
    )
    svc.state.device = {"serial": "SER1"}
    svc.state.status = "succeeded"
    store.save(svc.state)

    plan = svc.request_repack(variants=["dex"], gadget="/tmp/libgadget.so")
    with pytest.raises(SessionConfirmationError) as excinfo:
        svc.run_repack(plan["confirmation_token"], variants=["asset"])
    assert excinfo.value.code == "confirmation_mismatch"

    plan = svc.request_repack(variants=["dex"], gadget="/tmp/libgadget.so")
    with pytest.raises(SessionConfirmationError) as excinfo:
        svc.run_repack(plan["confirmation_token"], gadget="/tmp/outro.so")
    assert excinfo.value.code == "confirmation_mismatch"

    called = {}

    def fake_run_repack(self, variants, gadget):
        called["variants"] = list(variants)
        called["gadget"] = gadget
        return {"status": "ok"}

    monkeypatch.setattr(RaspilotService, "_run_repack", fake_run_repack)
    plan = svc.request_repack(variants=["dex"], gadget="/tmp/libgadget.so")
    result = svc.run_repack(
        plan["confirmation_token"],
        variants=["dex"],
        gadget="/tmp/libgadget.so",
    )
    assert result == {"status": "ok"}
    assert called == {"variants": ["dex"], "gadget": "/tmp/libgadget.so"}


def test_confirm_action_is_atomic_across_loaded_copies(tmp_path):
    store = SessionStore(str(tmp_path / "sessions"))
    state = store.create("com.example.app")
    state.device = {"serial": "SER1"}
    store.save(state)
    pending = store.request_action(
        state, "repack", {"variants": ["dex"]}, device="SER1"
    )

    first = store.load(state.session_id)
    second = store.load(state.session_id)
    payload = store.confirm_action(
        first, pending["token"], action="repack", device="SER1"
    )
    assert payload["variants"] == ["dex"]

    with pytest.raises(SessionConfirmationError) as excinfo:
        store.confirm_action(
            second, pending["token"], action="repack", device="SER1"
        )
    assert excinfo.value.code == "confirmation_required"


def test_secrets_and_token_never_reach_session_json_or_cli(tmp_path, capsys):
    store = SessionStore(str(tmp_path / "sessions"))
    config = _config(tmp_path, stage="basic")
    config.tamper_key_pass = "chave-secreta"
    config.tamper_store_pass = "store-secreto"
    svc = RaspilotService.create(config, store=store, device=FakeDevice())
    svc.state.device = {"serial": "SER1"}
    svc.state.status = "succeeded"
    store.save(svc.state)
    plan = svc.request_repack(variants=["dex"])
    token = plan["confirmation_token"]

    session_dir = Path(svc.state.directory)
    session_text = (session_dir / "session.json").read_text(encoding="utf-8")
    assert "chave-secreta" not in session_text
    assert "store-secreto" not in session_text
    assert token not in session_text
    assert "token_hash" not in session_text

    secrets_path = session_dir / "secrets.json"
    secrets = json.loads(secrets_path.read_text(encoding="utf-8"))
    assert secrets["tamper_key_pass"] == "chave-secreta"
    assert secrets["tamper_store_pass"] == "store-secreto"
    assert (secrets_path.stat().st_mode & 0o777) == 0o600

    pending_text = (session_dir / "pending_action.json").read_text(
        encoding="utf-8"
    )
    assert token not in pending_text
    assert "token_hash" in pending_text

    args = mainmod.parse_args([
        "--show-session", svc.state.session_id,
        "--state-dir", str(store.root),
    ])
    assert mainmod.run_show_session(args) == 0
    output = capsys.readouterr().out
    assert "chave-secreta" not in output
    assert "store-secreto" not in output
    assert token not in output
    assert "token_hash" not in output


def test_resume_loads_secret_sidecar_for_internal_use(tmp_path):
    store = SessionStore(str(tmp_path / "sessions"))
    config = _config(tmp_path, stage="basic")
    config.tamper_key_pass = "chave-interna"
    config.tamper_store_pass = "store-interno"
    svc = RaspilotService.create(config, store=store)
    sid = svc.state.session_id

    resumed_config = _config(tmp_path, stage="report", session_id=sid)
    resumed = RaspilotService.resume(resumed_config, store=store)
    assert resumed.config.tamper_key_pass == "chave-interna"
    assert resumed.config.tamper_store_pass == "store-interno"
    # A cópia pública (sidecar/session.json) continua sem os segredos.
    assert "chave-interna" not in (
        Path(svc.state.directory) / "session.json"
    ).read_text(encoding="utf-8")


# ----------------------------------------------------------------------
# Guarda de execução e atualizações concorrentes
# ----------------------------------------------------------------------
def test_run_check_refuses_during_running_assessment(tmp_path):
    store = SessionStore(str(tmp_path / "sessions"))
    state = store.create("com.example.app")
    state.stage = "basic"
    state.status = "running"
    state.progress = {"pid": os.getpid(), "heartbeat_at": state.updated_at}
    store.save(state)
    svc = RaspilotService.resume(
        _config(tmp_path, stage="basic", session_id=state.session_id),
        store=store,
        device=FakeDevice(),
    )
    with pytest.raises(SessionBusy):
        svc.run_check("anti_root")


def test_run_check_refuses_when_registered_as_running(tmp_path):
    store = SessionStore(str(tmp_path / "sessions"))
    state = store.create("com.example.app")
    state.status = "succeeded"
    store.save(state)
    svc = RaspilotService.resume(
        _config(tmp_path, stage="basic", session_id=state.session_id),
        store=store,
        device=FakeDevice(),
    )
    service_mod._RUNNING_SERVICES[state.session_id] = object()
    try:
        with pytest.raises(SessionBusy):
            svc.run_check("anti_root")
    finally:
        service_mod._RUNNING_SERVICES.pop(state.session_id, None)


def test_run_repack_refuses_during_running_assessment_without_consuming(tmp_path):
    store = SessionStore(str(tmp_path / "sessions"))
    state = store.create("com.example.app")
    state.device = {"serial": "SER1"}
    state.status = "running"
    state.progress = {"pid": os.getpid(), "heartbeat_at": state.updated_at}
    store.save(state)
    pending = store.request_action(
        state, "repack", {"variants": ["dex"]}, device="SER1"
    )
    svc = RaspilotService.resume(
        _config(tmp_path, stage="basic", session_id=state.session_id),
        store=store,
        device=FakeDevice(),
    )
    with pytest.raises(SessionBusy):
        svc.run_repack(pending["token"], variants=["dex"])
    # A guarda roda antes do consumo: o token continua pendente.
    assert store.load(state.session_id).pending_action is not None


def test_external_cancel_and_pending_survive_runner_save(tmp_path):
    store = SessionStore(str(tmp_path / "sessions"))
    state = store.create("com.example.app")
    state.device = {"serial": "SER1"}
    store.save(state)

    runner = store.load(state.session_id)
    external = store.load(state.session_id)
    assert store.request_cancel(external) is True
    store.request_action(
        external, "repack", {"variants": ["dex"]}, device="SER1"
    )

    runner.results = {"anti_root": {"is_rooted": False}}
    store.save(runner)

    merged = store.load(state.session_id)
    assert merged.cancel_requested is True
    assert merged.pending_action is not None
    assert merged.pending_action["action"] == "repack"
    assert merged.results["anti_root"]["is_rooted"] is False


# ----------------------------------------------------------------------
# Ciclo de vida assíncrono
# ----------------------------------------------------------------------
def test_run_async_submit_failure_marks_session_failed(tmp_path, monkeypatch):
    store = SessionStore(str(tmp_path / "sessions"))
    svc = RaspilotService.create(
        _config(tmp_path, stage="full"), store=store, device=FakeDevice()
    )

    def boom(*args, **kwargs):
        raise RuntimeError("executor indisponível")

    monkeypatch.setattr(service_mod._EXECUTOR, "submit", boom)
    with pytest.raises(RuntimeError):
        svc.run_async()

    state = store.load(svc.state.session_id)
    assert state.status == "failed"
    assert svc.state.session_id not in service_mod._RUNNING_SERVICES


def test_run_async_validation_failure_marks_session_failed(tmp_path):
    store = SessionStore(str(tmp_path / "sessions"))
    state = store.create("com.example.app")
    store.request_cancel(state)
    state.status = "succeeded"
    store.save(state)
    svc = RaspilotService.resume(
        _config(tmp_path, stage="basic", session_id=state.session_id),
        store=store,
        device=FakeDevice(),
    )
    future = svc.run_async()
    with pytest.raises(SessionStateError):
        future.result(timeout=10)
    saved = store.load(state.session_id)
    assert saved.status == "failed"
    assert saved.status != "running"


def test_report_only_without_results_terminates_failed(tmp_path):
    store = SessionStore(str(tmp_path / "sessions"))
    state = store.create("com.example.app")
    svc = RaspilotService.resume(
        _config(tmp_path, stage="report", session_id=state.session_id),
        store=store,
    )
    future = svc.run_async()
    future.result(timeout=10)
    saved = store.load(state.session_id)
    assert saved.status == "failed"


def test_all_error_results_mark_failed_and_report_keeps_it(tmp_path, monkeypatch):
    def error_checks(svc):
        svc.reporter.collect("anti_root", {"error": "falha simulada"})

    monkeypatch.setattr(RaspilotService, "_run_checks", error_checks)
    store = SessionStore(str(tmp_path / "sessions"))
    svc = RaspilotService.create(
        _config(tmp_path, stage="full"), store=store, device=FakeDevice()
    )
    svc.run_dynamic()
    sid = svc.state.session_id
    assert store.load(sid).status == "failed"

    report_svc = RaspilotService.resume(
        _config(tmp_path, stage="report", session_id=sid), store=store
    )
    report_svc.generate_report()
    assert store.load(sid).status == "failed"


def test_skipped_check_does_not_increment_completed(tmp_path, monkeypatch):
    def checks(svc):
        svc._run_step(
            "anti_root", lambda: {}, skipped=True, skip_reason="sem java"
        )
        svc._run_step("anti_frida", lambda: {"frida_present": True})

    monkeypatch.setattr(RaspilotService, "_run_checks", checks)
    store = SessionStore(str(tmp_path / "sessions"))
    svc = RaspilotService.create(
        _config(tmp_path, stage="full", skip=["anti_root"]),
        store=store,
        device=FakeDevice(),
    )
    svc.run_dynamic()
    saved = store.load(svc.state.session_id)
    assert saved.results["anti_root"]["skipped"] is True
    assert saved.progress["completed"] == 1


# ----------------------------------------------------------------------
# Performance, listagem e validações pequenas
# ----------------------------------------------------------------------
def test_wait_for_status_polls_progress_sidecar(tmp_path, monkeypatch):
    import threading

    store = SessionStore(str(tmp_path / "sessions"))
    state = store.create("com.example.app")
    state.status = "running"
    state.progress = {"pid": os.getpid(), "heartbeat_at": state.updated_at}
    store.save(state)

    calls = []
    original_load = store.load

    def counting_load(session_id, reconcile=True):
        calls.append(session_id)
        return original_load(session_id, reconcile=reconcile)

    monkeypatch.setattr(store, "load", counting_load)

    def finish():
        loaded = original_load(state.session_id)
        loaded.status = "succeeded"
        store.save(loaded)

    timer = threading.Timer(0.05, finish)
    timer.start()
    try:
        result = sessions_mod.wait_for_status(
            store, state.session_id, timeout=2, poll=0.01
        )
    finally:
        timer.cancel()
        timer.join()
    assert result.status == "succeeded"
    # Primeiro tick reconcilia o estado completo; depois só a leitura
    # final usa load novamente.
    assert len(calls) == 2


def test_list_prefers_meta_and_skips_malformed(tmp_path, caplog):
    store = SessionStore(str(tmp_path / "sessions"))
    state = store.create("com.example.app")
    assert (Path(state.directory) / "meta.json").is_file()

    # meta.json basta: session.json pode estar corrompido sem quebrar a lista.
    (Path(state.directory) / "session.json").write_text("{ inválido")
    assert [item.session_id for item in store.list()] == [state.session_id]

    bad = store.root / "sessao_quebrada"
    bad.mkdir()
    (bad / "meta.json").write_text("{")
    (bad / "session.json").write_text("{")
    with caplog.at_level(logging.WARNING, logger="raspilot.sessions"):
        listed = store.list()
    assert all(item.session_id != "sessao_quebrada" for item in listed)
    assert any("ignorada" in record.message.lower() for record in caplog.records)

    # E a criação continua funcionando apesar do diretório inválido.
    another = store.create("com.example.outro")
    assert another.session_id in {item.session_id for item in store.list()}


@pytest.mark.parametrize("value", [".", "..", ".oculta", "foo/.bar"])
def test_session_id_rejects_dot_path_components(tmp_path, value):
    store = SessionStore(str(tmp_path / "sessions"))
    with pytest.raises(SessionNotFound):
        store.session_dir(value)


def test_cancel_finished_session_is_a_noop(tmp_path):
    store = SessionStore(str(tmp_path / "sessions"))
    state = store.create("com.example.app")
    state.status = "succeeded"
    store.save(state)

    payload = RaspilotService.cancel_session(state.session_id, store=store)
    assert payload["cancel_requested"] is False
    assert store.load(state.session_id).cancel_requested is False
    assert not (Path(state.directory) / "cancel.json").exists()


def test_list_reconciles_orphan_without_truncating_full_state(tmp_path, monkeypatch):
    monkeypatch.setattr(sessions_mod, "_pid_alive", lambda pid: False)
    store = SessionStore(str(tmp_path / "sessions"))
    state = store.create("com.example.app")
    state.status = "running"
    state.results = {"anti_root": {"is_rooted": False}}
    state.progress = {"pid": 424242, "heartbeat_at": state.updated_at}
    store.save(state)

    listed = store.list()
    assert len(listed) == 1
    assert listed[0].status == "interrupted"
    # A reconciliação via list() usou o estado completo, não o meta parcial.
    assert store.load(state.session_id).results["anti_root"]["is_rooted"] is False


def test_confirmation_token_is_bound_to_its_action(tmp_path):
    store = SessionStore(str(tmp_path / "sessions"))
    state = store.create("com.example.app")
    state.device = {"serial": "SER1"}
    store.save(state)
    pending = store.request_action(state, "outra_acao", {}, device="SER1")
    with pytest.raises(SessionConfirmationError) as excinfo:
        store.confirm_action(
            state, pending["token"], action="repack", device="SER1"
        )
    assert excinfo.value.code == "confirmation_mismatch"


def test_basic_stage_records_repack_not_executed_reason(tmp_path, monkeypatch):
    monkeypatch.setattr(RaspilotService, "_run_checks", _fake_results)
    config = _config(tmp_path, stage="basic")
    store = SessionStore(str(tmp_path / "sessions"))
    svc = RaspilotService.create(config, store=store, device=FakeDevice())
    result = svc.run_dynamic()

    state = store.load(svc.state.session_id)
    assert state.stage == "basic"
    doc = json.loads(Path(result.json_path).read_text(encoding="utf-8"))
    reason = doc["metadata"]["repack"]["reason"]
    assert reason == "repack not executed: use --stage full"
    assert doc["metadata"]["run"]["repack"]["executed"] is False


def test_full_stage_skips_repack_without_confirmation(tmp_path, monkeypatch):
    monkeypatch.setattr(RaspilotService, "_run_checks", _fake_results)
    config = _config(tmp_path, stage="full")
    store = SessionStore(str(tmp_path / "sessions"))
    svc = RaspilotService.create(config, store=store, device=FakeDevice())
    result = svc.run_dynamic()

    state = store.load(svc.state.session_id)
    assert state.stage == "full"
    doc = json.loads(Path(result.json_path).read_text(encoding="utf-8"))
    repack = doc["metadata"]["repack"]
    assert repack["executed"] is False
    assert "confirmation" in repack["reason"]
    assert "wiping its data" in repack["reason"]


def test_full_stage_runs_repack_after_confirmation(tmp_path, monkeypatch):
    monkeypatch.setattr(RaspilotService, "_run_checks", _fake_results)
    monkeypatch.setattr(
        RaspilotService,
        "_repack_probe",
        lambda self, variants, gadget: {
            "tamper_detected": False,
            "bypass_successful": True,
            "probe_method": "repack",
            "bypass_method": "repack",
            "status_hint": "FALHOU",
        },
    )
    config = _config(tmp_path, stage="full")
    store = SessionStore(str(tmp_path / "sessions"))
    svc = RaspilotService.create(config, store=store, device=FakeDevice())
    svc.repack_prompt = lambda info: True
    result = svc.run_dynamic()

    state = store.load(svc.state.session_id)
    assert state.pending_action is None
    doc = json.loads(Path(result.json_path).read_text(encoding="utf-8"))
    assert doc["metadata"]["repack"]["executed"] is True
    assert doc["summary"]["anti_tampering"]["probe_method"] == "repack"


def test_full_stage_denied_confirmation_aborts_before_repack(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(RaspilotService, "_run_checks", _fake_results)
    monkeypatch.setattr(
        RaspilotService,
        "_repack_probe",
        lambda *a, **k: pytest.fail("repack não deveria executar"),
    )
    config = _config(tmp_path, stage="full")
    store = SessionStore(str(tmp_path / "sessions"))
    svc = RaspilotService.create(config, store=store, device=FakeDevice())
    svc.repack_prompt = lambda info: False
    result = svc.run_dynamic()

    doc = json.loads(Path(result.json_path).read_text(encoding="utf-8"))
    assert doc["metadata"]["repack"]["executed"] is False
    assert "denied" in doc["metadata"]["repack"]["reason"]


def test_spawn_failure_is_collected_and_pipeline_continues(tmp_path, monkeypatch):
    """Falha de spawn vira erro estruturado e não derruba os checks restantes."""
    from checks.anti_emulator import AntiEmulatorCheck
    from checks.anti_frida import AntiFridaCheck
    from checks.anti_hooking import AntiHookingCheck
    from checks.anti_proxy import AntiProxyCheck
    from checks.anti_root import AntiRootCheck
    from checks.anti_tampering import AntiTamperingCheck
    from checks.ssl_pinning import SSLPinningCheck

    monkeypatch.setattr(RaspilotService, "_run_stage_repack", lambda self, serial: {
        "executed": False, "reason": "repack not executed: use --stage full",
    })
    store = SessionStore(str(tmp_path / "sessions"))
    svc = RaspilotService.create(
        _config(tmp_path, stage="basic"), store=store, device=FakeDevice()
    )
    svc.device_info = svc.dm.get_device_info()
    svc.static_profile = {
        "available": True, "engine": "asc", "apk": {"sha256": "same"},
        "summary": {"vectors": {}}, "vectors": {}, "coverage": {},
    }
    svc._prepare_reporter()
    svc.reporter.static_profile = svc.static_profile
    def boom_spawn(*a, **k):
        raise RuntimeError("spawn boom")
    monkeypatch.setattr(svc.dm, "spawn_app", boom_spawn)
    monkeypatch.setattr(
        service_mod, "run_combined_bypass", lambda *a, **k: (None, None)
    )
    for cls in (
        AntiRootCheck, AntiFridaCheck, AntiHookingCheck, AntiProxyCheck,
        AntiTamperingCheck, SSLPinningCheck, AntiEmulatorCheck,
    ):
        monkeypatch.setattr(
            cls, "run_all",
            lambda self, *a, **k: {
                "protection_detected": False,
                "bypass_successful": None,
                "bypass_skipped_reason": "sem proteção",
            },
        )
    svc._run_checks()
    assert any(item["check"] == "spawn" for item in svc.errors)
    assert svc.reporter.results["anti_frida"]["error"]


def test_combined_bypass_runs_with_default_auto_hook_method(
    tmp_path, monkeypatch
):
    """O default hook_method=auto participa do bypass combinado."""
    from checks.anti_emulator import AntiEmulatorCheck
    from checks.anti_frida import AntiFridaCheck
    from checks.anti_hooking import AntiHookingCheck
    from checks.anti_proxy import AntiProxyCheck
    from checks.anti_root import AntiRootCheck
    from checks.anti_tampering import AntiTamperingCheck
    from checks.ssl_pinning import SSLPinningCheck

    calls = []

    def fake_combined(*args, **kwargs):
        calls.append(True)
        return (None, None)

    monkeypatch.setattr(service_mod, "run_combined_bypass", fake_combined)
    monkeypatch.setattr(RaspilotService, "_run_stage_repack", lambda self, serial: {
        "executed": False, "reason": "repack not executed: use --stage full",
    })
    store = SessionStore(str(tmp_path / "sessions"))
    svc = RaspilotService.create(
        _config(tmp_path, stage="basic", hook_method="auto"),
        store=store,
        device=FakeDevice(),
    )
    svc.device_info = svc.dm.get_device_info()
    svc.static_profile = {
        "available": True, "engine": "asc", "apk": {"sha256": "same"},
        "summary": {"vectors": {}}, "vectors": {}, "coverage": {},
    }
    svc._prepare_reporter()
    svc.reporter.static_profile = svc.static_profile
    monkeypatch.setattr(svc.dm, "spawn_app", lambda *a, **k: object())
    monkeypatch.setattr(svc.dm, "get_app_pid", lambda *a, **k: None)
    for cls in (
        AntiRootCheck, AntiFridaCheck, AntiHookingCheck, AntiProxyCheck,
        AntiTamperingCheck, SSLPinningCheck, AntiEmulatorCheck,
    ):
        monkeypatch.setattr(
            cls, "run_all",
            lambda self, *a, **k: {
                "protection_detected": False,
                "bypass_successful": None,
                "bypass_skipped_reason": "sem proteção",
            },
        )
    svc._run_checks()
    assert calls == [True]


def test_late_cancel_does_not_poison_finished_session(tmp_path, monkeypatch):
    """Cancelamento que chega na última checagem é consumido no sucesso."""
    store = SessionStore(str(tmp_path / "sessions"))
    svc_ref = {}

    def checks_late_cancel(svc):
        _fake_results(svc)
        svc.request_cancel()

    monkeypatch.setattr(RaspilotService, "_run_checks", checks_late_cancel)
    svc = RaspilotService.create(
        _config(tmp_path, stage="basic"),
        store=store,
        device=FakeDevice(),
    )
    svc_ref["svc"] = svc
    result = svc.run_dynamic()
    saved = store.load(svc.state.session_id)
    assert saved.status == "succeeded"
    assert saved.cancel_requested is False
    assert not (Path(saved.directory) / "cancel.json").exists()
    assert result.json_path
    # A sessão continua retomável para uma ação avulsa.
    svc.run_check("anti_root")


def test_wait_detects_orphan_on_first_poll(tmp_path, monkeypatch):
    import time
    import sessions as sessions_module

    monkeypatch.setattr(sessions_module, "_pid_alive", lambda pid: False)
    store = SessionStore(str(tmp_path / "sessions"))
    state = store.create("com.example.app")
    state.status = "running"
    state.progress = {"pid": 424242, "heartbeat_at": state.updated_at}
    store.save(state)
    started = time.monotonic()
    result = sessions_module.wait_for_status(
        store, state.session_id, timeout=5, poll=0.05
    )
    assert result.status == "interrupted"
    assert time.monotonic() - started < 1.0


def test_interrupted_signal_marks_interrupted(tmp_path, monkeypatch):
    from service import RunInterrupted

    monkeypatch.setattr(
        RaspilotService,
        "_run_checks",
        lambda self: (_ for _ in ()).throw(RunInterrupted("SIGTERM")),
    )
    store = SessionStore(str(tmp_path / "sessions"))
    svc = RaspilotService.create(
        _config(tmp_path, stage="basic"),
        store=store,
        device=FakeDevice(),
    )
    with pytest.raises(RunInterrupted):
        svc.run_dynamic()
    saved = store.load(svc.state.session_id)
    assert saved.status == "interrupted"
    payload = store.status_payload(saved)
    assert payload["error_code"] == "interrupted"


def test_degraded_run_is_succeeded_with_errors_and_partial_code(
    tmp_path, monkeypatch
):
    def checks(svc):
        svc.reporter.collect("anti_root", {"is_rooted": False, "protection_detected": True, "bypass_successful": True})
        svc.reporter.collect("anti_frida", {"error": "falhou"})

    monkeypatch.setattr(RaspilotService, "_run_checks", checks)
    store = SessionStore(str(tmp_path / "sessions"))
    svc = RaspilotService.create(
        _config(tmp_path, stage="basic"), store=store, device=FakeDevice()
    )
    svc.run_dynamic()
    saved = store.load(svc.state.session_id)
    assert saved.status == "succeeded_with_errors"
    payload = store.status_payload(saved)
    assert payload["error_code"] == "partial"
    assert payload["checks"]["anti_frida"]["outcome"] == "error"


def test_status_payload_raw_outcome_has_no_fail_open_ok(tmp_path):
    store = SessionStore(str(tmp_path / "sessions"))
    state = store.create("com.example.app")
    state.results = {
        "anti_hooking": {
            "protection_detected": False,
            "bypass_successful": None,
        },
        "ssl_pinning": {
            "pinning_detected": False,
            "pinning_type": "none",
            "bypass_successful": None,
        },
    }
    state.status = "succeeded"
    store.save(state)
    payload = store.status_payload(store.load(state.session_id))
    assert payload["checks"]["anti_hooking"]["outcome"] == "not_applicable"
    assert payload["checks"]["ssl_pinning"]["outcome"] == "not_applicable"
    assert all(item["outcome"] != "ok" for item in payload["checks"].values())


def test_run_async_refuses_session_already_running_on_disk(tmp_path, monkeypatch):
    import os

    store = SessionStore(str(tmp_path / "sessions"))
    state = store.create("com.example.app")
    state.status = "running"
    state.progress = {
        "pid": os.getpid(), "run_id": "outro-run",
        "heartbeat_at": state.updated_at,
    }
    store.save(state)
    svc = RaspilotService.resume(
        _config(tmp_path, stage="basic", session_id=state.session_id),
        store=store,
        device=FakeDevice(),
    )
    with pytest.raises(SessionBusy):
        svc.run_async()
    saved = store.load(state.session_id)
    assert saved.progress["run_id"] == "outro-run"


def test_checks_do_not_rewrite_full_session_json_per_step(tmp_path, monkeypatch):
    calls = {"save": 0, "progress": 0}
    store = SessionStore(str(tmp_path / "sessions"))
    original_save = store.save
    original_progress = store.save_progress

    def counting_save(state):
        calls["save"] += 1
        return original_save(state)

    def counting_progress(state):
        calls["progress"] += 1
        return original_progress(state)

    monkeypatch.setattr(store, "save", counting_save)
    monkeypatch.setattr(store, "save_progress", counting_progress)

    def checks(svc):
        for _ in range(4):
            svc._persist_progress("anti_root", done=False)
            svc._persist_progress("anti_root", done=True)
        _fake_results(svc)

    monkeypatch.setattr(RaspilotService, "_run_checks", checks)
    svc = RaspilotService.create(
        _config(tmp_path, stage="basic"), store=store, device=FakeDevice()
    )
    svc.run_dynamic()
    # 8 updates de progresso não regravam session.json inteiro.
    assert calls["progress"] >= 8
    assert calls["save"] <= 4


def test_avd_lock_is_acquired_before_boot(tmp_path, monkeypatch):
    from avd_manager import AvdConfig

    store = SessionStore(str(tmp_path / "sessions"))
    svc = RaspilotService.create(
        _config(tmp_path, stage="basic", avd=True),
        store=store,
        device=FakeDevice(),
    )
    cfg = AvdConfig(avd_name="test_avd", port=5554)
    monkeypatch.setattr(AvdConfig, "load", classmethod(lambda cls, path=None: cfg))
    started = []
    class FakeAvd:
        def __init__(self, config):
            pass
        def start(self):
            started.append(True)
            return "emulator-5554"
    monkeypatch.setattr(service_mod, "AvdManager", FakeAvd)
    with store.lock("device:emulator-5554"):
        with pytest.raises(SessionBusy):
            svc._activate_avd()
    assert started == []
