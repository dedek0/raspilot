"""Testes do cache local de APKs."""

from __future__ import annotations

import zipfile
from unittest import mock

from checks.apk_utils import pull_apk, scan_apk


def _dm(pulled):
    dm = mock.MagicMock()
    dm.run_shell.return_value = {
        "ok": True,
        "rc": 0,
        "stdout": "package:/data/app/base.apk\npackage:/data/app/split.apk",
        "stderr": "",
    }

    def fake_pull(cmd, timeout=300):
        pulled.append(cmd)
        with zipfile.ZipFile(cmd[2], "w") as archive:
            archive.writestr("AndroidManifest.xml", b"manifest")
        return "ok"

    dm._run_adb.side_effect = fake_pull
    return dm


def test_second_pull_uses_cache(tmp_path, monkeypatch):
    """O segundo pull do mesmo pacote/versão não baixa de novo."""
    monkeypatch.setenv("RASPILOT_CACHE_DIR", str(tmp_path / "cache"))
    pulled = []
    dm = _dm(pulled)

    first = pull_apk(dm, "com.example.app", str(tmp_path / "tmp1"))
    second = pull_apk(dm, "com.example.app", str(tmp_path / "tmp2"))

    assert len(first) == 2
    assert first == second
    assert len(pulled) == 2


def test_cache_can_be_disabled(tmp_path, monkeypatch):
    """RASPILOT_APK_CACHE=0 força novo download."""
    monkeypatch.setenv("RASPILOT_CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.setenv("RASPILOT_APK_CACHE", "0")
    pulled = []
    dm = _dm(pulled)

    first = pull_apk(dm, "com.example.app", str(tmp_path / "tmp1"))
    second = pull_apk(dm, "com.example.app", str(tmp_path / "tmp2"))
    assert len(pulled) == 4
    assert len(first) == 2 and len(second) == 2
    assert all(zipfile.is_zipfile(path) for path in first + second)


def test_scan_covers_react_native_bundle_and_js(tmp_path):
    """Bundles React Native/Hermes, JS e resources.arsc entram no scan."""
    apk = tmp_path / "rn.apk"
    with zipfile.ZipFile(apk, "w") as archive:
        archive.writestr("AndroidManifest.xml", b"manifest")
        archive.writestr(
            "assets/index.android.bundle",
            b"var x = 'http.proxyHost';",
        )
        archive.writestr("assets/app.js", b"fetch('/api'); frida;")
        archive.writestr("resources.arsc", b"TRANSPORT_VPN")
        archive.writestr("classes.dex", b"nada")

    signatures = [
        ("proxy", [(b"http.proxyHost", "propriedade http.proxyHost")]),
        ("vpn", [(b"TRANSPORT_VPN", "TRANSPORT_VPN")]),
        ("frida", [(b"frida", "string frida")]),
    ]
    found = scan_apk(str(apk), signatures)
    assert "proxy" in found
    assert "vpn" in found
    assert "frida" in found
