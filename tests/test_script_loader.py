"""Testes do script_loader — prelúdio da bridge Java (Frida 17+)."""

from __future__ import annotations

import glob
import os
import threading
import time
from unittest import mock

import pytest

import script_loader


class TestJavaBridge:
    """Prelúdio da bridge Java do frida-tools."""

    def test_bridge_available_in_frida_tools_14(self):
        """A bridge pré-compilada existe no frida-tools instalado."""
        assert script_loader.java_bridge_available() is True

    def test_prelude_defines_java(self):
        """O prelúdio define `var Java = bridge` após o bundle da bridge."""
        prelude = script_loader.java_bridge_prelude()
        assert "var bridge" in prelude
        assert prelude.rstrip().endswith("var Java = bridge;")

    def test_prepare_script_prepends_bridge(self):
        """prepare_script concatena prelúdio + código original."""
        source = "send(typeof Java);"
        prepared = script_loader.prepare_script(source)
        assert prepared.endswith(source)
        assert "var Java = bridge;" in prepared

    def test_prepare_script_includes_compat_helpers(self):
        """O prelúdio sempre inclui os helpers de compat Frida 16/17."""
        prepared = script_loader.prepare_script("send(1);")
        assert "function raspilotFindExport" in prepared
        assert "function raspilotPerformJava" in prepared
        assert "function raspilotCallerIsAppCode" in prepared
        assert "performNow" in prepared
        assert "findGlobalExportByName" in prepared

    def test_prepare_without_bridge_keeps_compat(self):
        """Sem a bridge (instalação antiga), o script mantém o compat."""
        with mock.patch.object(script_loader, "_BRIDGES_DIR", None):
            source = "send('x');"
            prepared = script_loader.prepare_script(source)
            assert prepared.endswith(source)
            assert "var Java = bridge;" not in prepared
            assert "function raspilotFindExport" in prepared

    def test_load_script_uses_prepared_source(self):
        """load_script cria o script com o código preparado e carrega."""
        fake_script = mock.MagicMock()
        fake_session = mock.MagicMock()
        fake_session.create_script.return_value = fake_script

        cb = mock.MagicMock()
        script_loader.load_script(
            fake_session, "send(1);", on_message=cb, name="t"
        )

        kwargs = fake_session.create_script.call_args
        prepared = kwargs[0][0] if kwargs[0] else kwargs[1]["source"]
        assert "var Java = bridge;" in prepared
        assert prepared.endswith("send(1);")
        fake_script.on.assert_called_once_with("message", cb)
        fake_script.load.assert_called_once()

    def test_load_script_file_reads_disk(self, tmp_path):
        """load_script_file lê o arquivo e delega ao load_script."""
        js = tmp_path / "x.js"
        js.write_text("send('file');", encoding="utf-8")
        fake_script = mock.MagicMock()
        fake_session = mock.MagicMock()
        fake_session.create_script.return_value = fake_script

        script_loader.load_script_file(fake_session, str(js))
        prepared = fake_session.create_script.call_args[0][0]
        assert prepared.endswith("send('file');")


class TestFrida17Compat:
    """Scripts do repositório usam as APIs compatíveis com Frida 17+."""

    SCRIPTS_DIR = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"
    )

    def test_no_legacy_module_find_export(self):
        """Nenhum script usa o Module.findExportByName estático (removido)."""
        paths = glob.glob(os.path.join(self.SCRIPTS_DIR, "*.js"))
        assert paths, "nenhum script .js encontrado"
        for path in paths:
            with open(path, encoding="utf-8") as fh:
                source = fh.read()
            assert "Module.findExportByName" not in source, (
                f"{os.path.basename(path)} usa a API removida do Frida 17"
            )

    def test_bypass_scripts_use_compat_helpers(self):
        """Os bypasses usam raspilotFindExport/raspilotPerformJava."""
        for name in ("anti_hooking_bypass.js", "anti_frida_bypass.js",
                     "anti_root_bypass.js", "ssl_bypass.js", "kill_trace.js",
                     "proc_filter.js"):
            with open(os.path.join(self.SCRIPTS_DIR, name), encoding="utf-8") as fh:
                source = fh.read()
            assert "raspilotFindExport" in source, f"{name} sem raspilotFindExport"
            if name != "proc_filter.js":
                # proc_filter.js é 100% nativo (sem hooks Java).
                assert ("raspilotPerformJava" in source
                        or "raspilotDeferJava" in source), \
                    f"{name} sem helper de camada Java"


class TestStealthLoadFailures:
    """Falha de uma camada de stealth é explícita, não silenciosa."""

    def test_missing_layer_is_reported(self):
        from checks import stealth

        class _Session:
            def create_script(self, source, **kwargs):
                raise RuntimeError("camada não carregou")

        loaded = stealth.load_stealth(
            _Session(), replacements={"__RASPILOT_FRIDA_PORT__": "27999"}
        )
        assert len(loaded) == 0
        assert set(loaded.missing) == {"proc_filter.js", "anti_frida_bypass.js"}
        assert loaded.ok is False
        assert loaded.errors["proc_filter.js"] == "camada não carregou"

    def test_java_phase_uses_bridge(self):
        from checks import stealth

        sources = []

        class _Script:
            def on(self, event, cb):
                pass

            def load(self):
                pass

            def unload(self):
                pass

        class _Session:
            def create_script(self, source, **kwargs):
                sources.append(source)
                return _Script()

        loaded = stealth.load_stealth(
            _Session(),
            replacements={"__RASPILOT_FRIDA_PORT__": "27999"},
            include_proc_filter=False,
            java_only=True,
            with_java_bridge=True,
        )
        assert loaded.ok is True
        assert sources and "var Java = bridge;" in sources[0]
        assert "var RASPILOT_JAVA_ONLY" in sources[0]
        assert "__RASPILOT_JAVA_ONLY__" not in sources[0]


class TestSafeUnload:
    """``safe_unload`` tolera scripts destruídos (processo alvo morreu)."""

    def test_calls_unload(self):
        """Script saudável é descarregado normalmente."""
        script = mock.MagicMock()
        script_loader.safe_unload(script)
        script.unload.assert_called_once()

    def test_ignores_destroyed_script(self):
        """`script is destroyed` não propaga exceção nem stacktrace."""
        script = mock.MagicMock()
        script.unload.side_effect = RuntimeError("script is destroyed")
        script_loader.safe_unload(script)  # não deve levantar

    def test_handles_none(self):
        """``None`` é um no-op."""
        script_loader.safe_unload(None)


class TestScriptReplacements:
    """Placeholders de configuração injetados antes da injeção."""

    def test_render_script_replaces_placeholders(self):
        """Placeholders __RASPILOT_*__ são trocados pelos valores reais."""
        source = "var port = __RASPILOT_FRIDA_PORT__;"
        rendered = script_loader.render_script(
            source, {"__RASPILOT_FRIDA_PORT__": "27999"}
        )
        assert rendered == "var port = 27999;"

    def test_load_script_applies_replacements(self):
        """load_script resolve placeholders antes de create_script."""
        fake_script = mock.MagicMock()
        fake_session = mock.MagicMock()
        fake_session.create_script.return_value = fake_script

        script_loader.load_script(
            fake_session,
            "send(__RASPILOT_FRIDA_PORT__);",
            replacements={"__RASPILOT_FRIDA_PORT__": "27999"},
        )
        prepared = fake_session.create_script.call_args[0][0]
        assert prepared.endswith("send(27999);")

    def test_package_name_is_rendered_as_json_string(self):
        """O pacote vira um literal JS válido, não um identificador cru."""
        source = "var pkg = __RASPILOT_PACKAGE_NAME__;"
        rendered = script_loader.render_script(
            source, {"__RASPILOT_PACKAGE_NAME__": "com.example.app"}
        )
        assert rendered == 'var pkg = "com.example.app";'

    def test_known_placeholders_have_safe_defaults(self):
        """Placeholders ausentes não chegam crus ao dispositivo."""
        rendered = script_loader.render_script(
            "var pkg = __RASPILOT_PACKAGE_NAME__;"
            "var port = __RASPILOT_FRIDA_PORT__;"
            "var javaOnly = __RASPILOT_JAVA_ONLY__;",
            {},
        )
        assert "__RASPILOT_" not in rendered
        assert 'var pkg = "";' in rendered
        assert "var port = 27999;" in rendered
        assert "var javaOnly = false;" in rendered


class _BlockingScript:
    def __init__(self, gate):
        self.gate = gate
        self.unloaded = False
        self.unload_calls = 0

    def on(self, _event, _cb):
        return None

    def load(self):
        self.gate.wait(10)

    def unload(self):
        self.unload_calls += 1
        self.unloaded = True


class _ScriptSession:
    def __init__(self, script):
        self.script = script

    def create_script(self, _source, **_kwargs):
        return self.script


class TestJsRuntimeIsolation:
    """O runtime é por thread; duas sessões não compartilham o global."""

    def test_runtime_is_thread_local(self):
        barrier = threading.Barrier(2)
        seen = {}

        def worker(runtime, key):
            script_loader.set_js_runtime(runtime)
            barrier.wait(timeout=5)
            session = mock.MagicMock()
            session.create_script.return_value = mock.MagicMock()
            script_loader.load_script(session, "send(1);", name=key)
            seen[key] = session.create_script.call_args.kwargs.get("runtime")

        threads = [
            threading.Thread(target=worker, args=("qjs", "qjs")),
            threading.Thread(target=worker, args=("v8", "v8")),
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=10)
        assert seen == {"qjs": "qjs", "v8": "v8"}


class TestLoadTimeoutDiscard:
    """``load_script`` com timeout não descarrega tardiamente a sessão."""

    def test_late_load_is_poisoned_not_unloaded(self, monkeypatch):
        monkeypatch.setattr(script_loader, "PENDING_LOAD_DISCARD_TIMEOUT", 0.05)
        gate = threading.Event()
        script = _BlockingScript(gate)
        session = _ScriptSession(script)

        with pytest.raises(TimeoutError):
            script_loader.load_script(
                session, "send(1);", name="lento", load_timeout=0.02
            )
        # A sessão não aceita outro script enquanto a carga está viva.
        with pytest.raises(TimeoutError, match="pendente"):
            script_loader.load_script(session, "send(2);")

        deadline = time.monotonic() + 2
        while time.monotonic() < deadline and not script_loader.is_poisoned(
            script
        ):
            time.sleep(0.01)
        assert script_loader.is_poisoned(script) is True
        assert script.unload_calls == 0

        gate.set()
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline and script_loader.pending_loads():
            time.sleep(0.01)
        # Mesmo depois de terminar, o script envenenado não é
        # descarregado (a sessão pode já estar em uso).
        assert script.unload_calls == 0

    def test_bounded_discard_unloads_when_load_finishes(self, monkeypatch):
        monkeypatch.setattr(script_loader, "PENDING_LOAD_DISCARD_TIMEOUT", 1.0)
        gate = threading.Event()
        script = _BlockingScript(gate)
        session = _ScriptSession(script)

        with pytest.raises(TimeoutError):
            script_loader.load_script(
                session, "send(1);", name="lento", load_timeout=0.01
            )
        threading.Timer(0.05, gate.set).start()

        deadline = time.monotonic() + 2
        while time.monotonic() < deadline and not script.unloaded:
            time.sleep(0.01)
        assert script.unloaded is True
        assert script_loader.is_poisoned(script) is False
        assert script_loader.pending_loads() == []
