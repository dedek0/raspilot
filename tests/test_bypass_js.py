"""Executable CI smoke for every scripts/*.js (issue #13).

Each script is rendered with its placeholders and evaluated under Node
in a VM with a Frida/Java bridge stub. Any load/syntax/runtime error
fails the test; this catches regressions that marker-only tests miss.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from script_loader import render_script

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = sorted((ROOT / "scripts").glob("*.js"))
HARNESS = Path(__file__).resolve().parent / "js_harness.js"


def _replacements() -> dict:
    return {
        "__RASPILOT_EMU_MODE__": '"mask"',
        "__RASPILOT_EMU_DEVICE_IS_EMULATOR__": "false",
        "__RASPILOT_EMU_ABI__": '"arm64-v8a"',
        "__RASPILOT_EMU_BUILD_TYPE__": '"user"',
        "__RASPILOT_EMU_SERIAL__": '""',
        "__RASPILOT_EMU_BOOTLOADER__": '""',
        "__RASPILOT_PROXY_MODE__": '"bypass"',
        "__RASPILOT_TAMPER_MODE__": '"probe"',
        "__RASPILOT_PACKAGE_NAME__": "com.example.app",
        "__RASPILOT_PACKAGE_QUOTED__": '"com.example.app"',
        "__RASPILOT_VENDOR_CLASSES__": "[]",
        "__RASPILOT_VERDICT_METHODS__": "[]",
        "__RASPILOT_BOOLEAN_VERDICT_METHODS__": "[]",
    }


@pytest.mark.parametrize(
    "script", SCRIPTS, ids=[item.name for item in SCRIPTS]
)
def test_script_loads_and_runs_under_node_stub(tmp_path, script):
    node = shutil.which("node")
    if not node:
        pytest.skip("node indisponível para o smoke de scripts Frida")
    rendered = render_script(script.read_text(encoding="utf-8"), _replacements())
    rendered_path = tmp_path / script.name
    rendered_path.write_text(rendered, encoding="utf-8")
    result = subprocess.run(
        [node, str(HARNESS), str(rendered_path)],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout.strip().splitlines()[-1])
    assert payload["ok"] is True
