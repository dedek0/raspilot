"""Testes do bootstrap nativo de stealth."""

from __future__ import annotations

import shutil
import subprocess

from checks.stealth import (
    ANTI_FRIDA_BYPASS_SCRIPT,
    PROC_FILTER_SCRIPT,
    load_stealth,
    unload_stealth,
)
from script_loader import render_script


class _Script:
    def __init__(self):
        self.unloaded = False

    def on(self, event, cb):
        pass

    def load(self):
        pass

    def unload(self):
        self.unloaded = True


class _Session:
    def __init__(self):
        self.sources = []
        self.scripts = []

    def create_script(self, source, **kwargs):
        script = _Script()
        self.sources.append(source)
        self.scripts.append(script)
        return script


def test_load_stealth_is_native_only_and_returns_scripts():
    """Stealth carrega proc_filter + bypass nativo sem bridge Java."""
    session = _Session()
    loaded = load_stealth(
        session,
        replacements={"__RASPILOT_FRIDA_PORT__": "27999"},
    )
    assert len(loaded) == 2
    assert len(session.sources) == 2
    for source in session.sources:
        assert "var Java = bridge;" not in source
    assert any("syscall" in src and "TracerPid" in src for src in session.sources)
    assert any("pthread_setname_np" in src for src in session.sources)
    unload_stealth(loaded)
    assert all(script.unloaded for script in session.scripts)


def test_script_files_exist_and_cover_hardening():
    """Os scripts de stealth existem e cobrem readlink/ptrace/syscall."""
    import os

    assert os.path.isfile(PROC_FILTER_SCRIPT)
    assert os.path.isfile(ANTI_FRIDA_BYPASS_SCRIPT)
    with open(PROC_FILTER_SCRIPT, encoding="utf-8") as fh:
        source = fh.read()
    for marker in (
        "readlink", "readlinkat", "ptrace", "syscall", "TracerPid",
        "libloader64_v8", "libloader32_v7", "pthread_setname_np",
    ):
        assert marker in source, f"filtro ausente: {marker}"


def _proc_filter_source() -> str:
    with open(PROC_FILTER_SCRIPT, encoding="utf-8") as fh:
        return fh.read()


def test_proc_filter_has_no_unguarded_placeholders():
    """A porta hexadecimal é derivada; nenhum placeholder fica no render."""
    source = _proc_filter_source()
    # Regressão: o placeholder hexadecimal era injetado sem aspas e gerava
    # JS inválido na porta padrão. Ele não deve existir mais no script.
    assert "__RASPILOT_FRIDA_PORT_HEX__" not in source
    assert "typeof __RASPILOT_FRIDA_PORT__" in source
    rendered = render_script(
        source,
        {
            "__RASPILOT_FRIDA_PORT__": "27999",
            "__RASPILOT_PACKAGE_NAME__": "com.example.app",
            "__RASPILOT_PACKAGE_QUOTED__": '"com.example.app"',
        },
    )
    assert "__RASPILOT_" not in rendered
    assert "27999" in rendered
    assert "69A2" in rendered and "69A3" in rendered
    assert "padStart" not in rendered


def test_proc_filter_rendered_port_is_valid_js(tmp_path):
    """O script renderizado é parseável e calcula o hex da porta."""
    rendered = render_script(
        _proc_filter_source(),
        {"__RASPILOT_FRIDA_PORT__": "27999"},
    )
    # Parser JS puro (quando disponível) valida a sintaxe mesmo em CI sem
    # Node; a execução real abaixo só roda se houver engine.
    try:
        import esprima  # type: ignore[import-not-found]
    except ImportError:
        esprima = None
    if esprima is not None:
        esprima.parseScript(rendered)

    node = shutil.which("node")
    if not node:
        return

    script = tmp_path / "proc_filter.js"
    script.write_text(rendered, encoding="utf-8")
    checked = subprocess.run(
        [node, "--check", str(script)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert checked.returncode == 0, checked.stderr

    # Executa só a derivação da porta (sem instalar os hooks) para
    # confirmar que o hexadecimal corresponde à porta decimal.
    probe = (
        "var Process = {arch: 'x64', pointerSize: 8};\n"
        + rendered.replace("\nmain();", "\n")
        + "\nconsole.log(FRIDA_NET_PORTS.join(','));\n"
    )
    probe_path = tmp_path / "proc_filter_probe.js"
    probe_path.write_text(probe, encoding="utf-8")
    result = subprocess.run(
        [node, str(probe_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "69A2,69A3,6D5F" in result.stdout


def test_proc_filter_covers_extended_read_paths_and_shared_fd_table():
    """Cobre pread/readv/fdopen/dup (FileChannel usa read/pread/readv)."""
    source = _proc_filter_source()
    for marker in (
        "pread", "pread64", "readv", "preadv", "fdopen", "dup2", "dup3",
        "fcntl", "open64", "opendir", "readdir", "__statx", "statx",
        "/net/unix", "FileChannel", "maskMarkers",
    ):
        assert marker in source, f"cobertura ausente: {marker}"
    # A camada libc e a camada syscall compartilham a mesma tabela; não
    # pode voltar a existir uma tabela separada (rawFdKind).
    assert "rawFdKind" not in source
    assert "fdKind" in source


def test_proc_filter_preserves_maps_shape_if_js_engine_available(tmp_path):
    """maps filtrado mantém tamanho e número de linhas (sem padding vazio)."""
    node = shutil.which("node")
    if not node:
        return
    rendered = _proc_filter_source()
    probe = (
        "var Process = {arch: 'x64', pointerSize: 8};\n"
        + rendered.replace("\nmain();", "\n")
        + """
var sample = '7f0000000000-7f0000100000 r-xp 00000000 08:01 1 /data/app/base.apk\\n'
    + '7f0000100000-7f0000200000 r-xp 00000000 08:01 2 /data/local/tmp/libloader64_v8.so\\n'
    + '7f0000200000-7f0000300000 r--p 00000000 08:01 3 /system/lib64/libc.so\\n';
var out = filterMaps(sample);
if (out.text.length !== sample.length) { throw new Error('size'); }
if (out.text.split('\\n').length !== sample.split('\\n').length) { throw new Error('lines'); }
if (out.text.indexOf('libloader64_v8') !== -1) { throw new Error('marker'); }
console.log('ok');
"""
    )
    probe_path = tmp_path / "proc_filter_maps.js"
    probe_path.write_text(probe, encoding="utf-8")
    result = subprocess.run(
        [node, str(probe_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "ok" in result.stdout


def test_proc_filter_has_native_read_gate_with_js_fallback():
    """read/pread usam CModule e só chamam JS para fds rastreados."""
    source = _proc_filter_source()
    for marker in (
        "CModule",
        "raspilot_set_tracked",
        "raspilot_read_gate",
        "raspilot_pread_gate",
        "raspilot_filter_read",
        "raspilot_filter_pread",
        "installNativeReadGate",
        "fast-path JS",
    ):
        assert marker in source, f"gate nativo ausente: {marker}"
    # O gate compilado consulta a tabela nativa antes de chamar o JS.
    assert "tracked[fd]" in source
    assert "if (n > 0) { raspilot_filter_read(fd, buf, n); }" in source
    # Fallback JS mantém o retorno imediato para fd não rastreado.
    assert "if (this._kind === null) { return; }" in source


def test_proc_filter_fast_path_and_native_gate_behavior(tmp_path):
    """Sem engine JS o teste é pulado; com Node, valida o fast-path."""
    node = shutil.which("node")
    if not node:
        return
    rendered = _proc_filter_source()
    probe = (
        "var Process = {arch: 'x64', pointerSize: 8};\n"
        "var send = function () {};\n"
        "var rpc = {};\n"
        + rendered.replace("\nmain();", "\n")
        + """
if (classifyProcPath('/data/app/base.apk') !== null) {
    throw new Error('non-proc path parsed');
}
if (classifyProcPath('/proc/self/maps') !== 'maps') {
    throw new Error('maps not classified');
}
trackFd(7, 'maps');
if (fdKind[7] !== 'maps') { throw new Error('track'); }
if (lookupFd(7) !== 'maps') { throw new Error('lookup'); }
untrackFd(7);
if (lookupFd(7) !== null) { throw new Error('untrack'); }
console.log('ok');
"""
    )
    probe_path = tmp_path / "proc_filter_gate.js"
    probe_path.write_text(probe, encoding="utf-8")
    result = subprocess.run(
        [node, str(probe_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "ok" in result.stdout


def test_load_stealth_injects_quoted_target_package(monkeypatch):
    """O package do alvo chega quotado para o filtro de /proc."""
    captured = {}

    def fake_load(session, path, **kwargs):
        captured.update(kwargs.get("replacements") or {})
        return _Script()

    monkeypatch.setattr("checks.stealth.load_script_file", fake_load)
    loaded = load_stealth(
        _Session(),
        replacements={"__RASPILOT_PACKAGE_NAME__": "com.example.frida"},
        load_native_frida=False,
    )
    assert loaded.missing == []
    assert captured["__RASPILOT_PACKAGE_QUOTED__"] == '"com.example.frida"'
    assert captured["__RASPILOT_JAVA_ONLY__"] == "false"


def test_proc_filter_scrubs_target_package_before_matching():
    """O path do próprio app não é tratado como artefato de hook."""
    with open(PROC_FILTER_SCRIPT, encoding="utf-8") as fh:
        source = fh.read()
    assert "__RASPILOT_PACKAGE_QUOTED__" in source
    assert "RASPILOT_TARGET_PACKAGE" in source
    assert "String(RASPILOT_TARGET_PACKAGE).toLowerCase()" in source
