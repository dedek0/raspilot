"""Calibration tests for paths without a static profile (#6)."""

from __future__ import annotations

import zipfile
from unittest import mock

from checks.anti_emulator import AntiEmulatorCheck
from checks.anti_frida import AntiFridaCheck
from checks.anti_hooking import AntiHookingCheck
from checks.anti_proxy import AntiProxyCheck
from checks.anti_root import AntiRootCheck
from checks.anti_tampering import AntiTamperingCheck
from checks.ssl_pinning import SSLPinningCheck
from checks.static import vector_view
from checks.static.profile import build_static_profile
from tests.conftest import FakeShellDM


def _make_apk(path, blobs):
    with zipfile.ZipFile(path, "w") as archive:
        for name, data in blobs.items():
            archive.writestr(name, data)
    return str(path)


def _asc_stub(classes, hits):
    class FakeAsc:
        version = "0.1.2.post3"

        def __init__(self, *args, **kwargs):
            pass

        def get_manifest(self, path, timeout=None):
            return {
                "ok": True,
                "stdout": '<manifest package="com.example.app"/>',
                "stderr": "", "rc": 0, "cmd": [], "cached": False,
            }

        def list_classes(self, path, prefix=None, timeout=None):
            return {
                "ok": True,
                "stdout": "\n".join(classes),
                "stderr": "", "rc": 0, "cmd": [], "cached": False,
            }

        def parse_classes(self, result):
            return [x.strip() for x in (result.get("stdout") or "").splitlines() if x.strip()]

        def find_refs_parsed(self, path, kind, value=None, class_name=None,
                             fuzzy_class=False, timeout=None):
            return {"ok": True, "hits": list(hits.get(value, [])), "error": None}

    return FakeAsc


def _synthetic_app_profile(tmp_path, monkeypatch):
    monkeypatch.setenv("RASPILOT_STATIC_CACHE", "0")
    apk = _make_apk(tmp_path / "app.apk", {"classes.dex": b"dex"})
    classes = [
        "Lokhttp3/CertificatePinner;",
        "Lorg/apache/http/impl/client/CloseableHttpClient;",
        "Landroid/net/VpnService;",
        "Lcom/example/app/Cache;",
    ]
    hits = {
        "android.net.VpnService": [{
            "dex": "classes.dex", "class": "Lcom/example/app/Net;",
            "method": "setup", "matched": "VpnService", "raw": "x",
        }],
        "http.proxyHost": [{
            "dex": "classes.dex", "class": "Lorg/apache/http/impl/client/DefaultHttpClient;",
            "method": "init", "matched": "http.proxyHost", "raw": "x",
        }],
        "getHttpProxy": [{
            "dex": "classes.dex", "class": "Lcom/example/app/Net;",
            "method": "read", "matched": "getHttpProxy", "raw": "x",
        }],
        "getDefaultProxy": [{
            "dex": "classes.dex", "class": "Lcom/example/app/Net;",
            "method": "read", "matched": "getDefaultProxy", "raw": "x",
        }],
        "java.security.MessageDigest": [{
            "dex": "classes.dex", "class": "Lcom/example/app/Cache;",
            "method": "hash", "matched": "MessageDigest", "raw": "x",
        }],
        "okhttp3.CertificatePinner": [{
            "dex": "classes.dex", "class": "Lokhttp3/CertificatePinner;",
            "method": "check", "matched": "CertificatePinner", "raw": "x",
        }],
    }
    monkeypatch.setattr("checks.static.profile.AscEngine", _asc_stub(classes, hits))
    monkeypatch.setattr("checks.static.profile.asc_available", lambda: True)
    profile = build_static_profile(
        None, "com.example.app", apk_path=apk, engine="asc"
    )
    assert profile["available"] is True
    return profile


def test_synthetic_networking_app_has_no_protection_anywhere(tmp_path, monkeypatch):
    profile = _synthetic_app_profile(tmp_path, monkeypatch)
    dm = mock.MagicMock()
    dm.run_shell.return_value = {"ok": True, "rc": 0, "stdout": "", "stderr": ""}
    dm.run_shell_root.return_value = dm.run_shell.return_value
    dm.is_app_alive.return_value = True
    dm.logcat_since.return_value = []
    dm.baseline = None
    dm.last_spawn_pid = 1
    dm.last_spawn_package = "com.example.app"

    # Proxy: VpnService/http.proxyHost demoted to context; query is not reaction.
    proxy = AntiProxyCheck(dm, mode="detect").run_all(
        "com.example.app",
        static_profile=profile,
        precomputed_detection={
            "detected": False, "observed": True,
            "detection_methods_found": ["System.getProperty: http.proxyHost"],
            "query_only": True, "app_alive_at_end": True,
        },
    )
    assert proxy["protection_detected"] is False

    # SSL pinning: OkHttp class in library owner stays weak, never strong pin.
    ssl = SSLPinningCheck(dm, mode="detect").run_all(
        "com.example.app", static_profile=profile
    )
    assert ssl["pinning_detected"] is False

    # Tamper: MessageDigest for cache is context, not a verdict.
    tamper = AntiTamperingCheck(dm, mode="detect").run_all(
        package_name="com.example.app", static_profile=profile
    )
    assert tamper["protection_detected"] is False
    assert tamper["tamper_detected"] in (False, None)

    assert vector_view(profile, "pinning")["effective"] is False
    assert vector_view(profile, "proxy")["effective"] is False
    assert vector_view(profile, "tamper")["effective"] is False

    # No other vector invents protection from this clean app.
    root = AntiRootCheck(FakeShellDM({})).run_all(
        package_name="com.example.app", static_profile=profile
    )
    assert root["protection_detected"] is False


def test_no_profile_checks_do_not_use_raw_byte_scans(tmp_path):
    apk = _make_apk(tmp_path / "any.apk", {
        "classes.dex": b"frida CertificatePinner VpnService MessageDigest"
    })
    for check in (
        AntiProxyCheck(object()),
        AntiHookingCheck(object()),
        AntiEmulatorCheck(object()),
    ):
        res = check.detect_static("com.example.app", apk_path=apk)
        assert res["static_detected"] is False
        assert res.get("available") is False

    ssl = SSLPinningCheck(object()).detect_pinning(
        "com.example.app", apk_path=apk
    )
    assert ssl["pinning_detected"] is False
    assert ssl.get("available") is False

    tamper = AntiTamperingCheck(object()).detect_static(
        "com.example.app", apk_path=apk
    )
    assert tamper["static_detected"] is False


def test_proxy_mask_only_emitted_with_real_value_markers():
    from checks.anti_proxy import PROXY_SCRIPT
    from pathlib import Path

    source = Path(PROXY_SCRIPT).read_text(encoding="utf-8")
    assert "hasRealProxyList" in source
    assert "hasRealValue" in source
    assert "ProxySelector.getDefault" in source
    assert "hookConcreteSelector" in source

    java = (
        Path(__file__).resolve().parent.parent
        / "instrumentation/xposed/src/com/raspilot/module/ProxyShield.java"
    ).read_text(encoding="utf-8")
    assert "hasRealProxy" in java
    assert "afterHookedMethod" in java
