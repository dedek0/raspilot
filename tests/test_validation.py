"""Package name validation tests (#8)."""

from __future__ import annotations

import pytest

import main as mainmod
from device_manager import DeviceManager
from mcp_api import RaspilotTools, ToolError
from service import RunConfig
from sessions import SessionStore
from validation import validate_package_name

PAYLOADS = [
    "com.example.app; rm -rf /data",
    "com.example.app$(id)",
    "com.example.app`id`",
    "x$(id)",
    "com.example.app && id",
    "../com.example.app",
    "com.example.app\nid",
]


def test_validate_accepts_legitimate_packages():
    for value in ("com.example.app", "com.foo", "a.b_c.D123"):
        assert validate_package_name(value) == value


@pytest.mark.parametrize("payload", PAYLOADS)
def test_cli_rejects_package_metacharacters(payload):
    with pytest.raises(SystemExit) as exc:
        mainmod.parse_args(["--package", payload])
    assert exc.value.code == 2


@pytest.mark.parametrize("payload", PAYLOADS)
def test_mcp_rejects_package_metacharacters(tmp_path, payload):
    tools = RaspilotTools(
        store=SessionStore(str(tmp_path / "sessions")), device_id="SER1"
    )
    with pytest.raises(ToolError) as excinfo:
        tools.iniciar_avaliacao(payload, device_id="SER1", stage="static")
    assert excinfo.value.code == "invalid_argument"
    assert "com.example.app" in str(excinfo.value)


@pytest.mark.parametrize("payload", PAYLOADS)
def test_run_config_rejects_package_metacharacters(payload):
    with pytest.raises(ValueError, match="invalid package"):
        RunConfig(package=payload)


@pytest.mark.parametrize("payload", PAYLOADS)
def test_device_manager_rejects_package_before_shell(payload):
    dm = DeviceManager()
    with pytest.raises(ValueError, match="invalid package"):
        dm.run_app_baseline(payload)
    with pytest.raises(ValueError, match="invalid package"):
        dm.spawn_app(payload)
