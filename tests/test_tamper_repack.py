"""Testes do teste de repack do APK."""

from __future__ import annotations

import zipfile
from pathlib import Path
from unittest import mock

import pytest

from checks import tamper_repack as repack


class FakeDM:
    """DeviceManager mínimo para o fluxo de repack."""

    def __init__(self):
        self.installed = 0
        self.uninstalled = 0
        self.launches = 0

    def run_shell(self, command, timeout=20):
        if command.startswith("pidof "):
            return {"ok": True, "stdout": "123", "stderr": ""}
        if "dumpsys window" in command:
            return {
                "ok": True,
                "stdout": (
                    "mCurrentFocus=Window{abc u0 "
                    "com.example.app/com.example.app.MainActivity}"
                ),
                "stderr": "",
            }
        return {"ok": True, "stdout": "", "stderr": ""}

    def logcat_mark(self):
        return 0

    def get_app_pid(self, package):
        return 123

    def wait_for_app_ready(self, package, timeout=2, pid=None):
        return True

    def is_app_alive(self, pid):
        return True

    def drive_ui(self, package, taps=3, timeout=90):
        return {"ok": True}

    def _run_adb(self, args, timeout=300):
        if args and args[0] == "uninstall":
            self.uninstalled += 1
        else:
            self.installed += 1
        return "Success"


def _obs(label, usable=True):
    return {
        "label": label,
        "pid": 123,
        "alive": usable,
        "foreground": usable,
        "usable": usable,
        "died_after": None if usable else 2,
        "logcat": {},
    }


class TestAssetVariant:
    def test_add_asset(self, tmp_path):
        source = tmp_path / "base.apk"
        with zipfile.ZipFile(source, "w") as archive:
            archive.writestr("AndroidManifest.xml", b"manifest")
            archive.writestr("classes.dex", b"dex")
        output = tmp_path / "asset.apk"
        ok, error = repack._add_asset(str(source), str(output))
        assert ok, error
        with zipfile.ZipFile(output) as archive:
            assert repack.ASSET_NAME in archive.namelist()
            assert archive.read(repack.ASSET_NAME) == repack.ASSET_CONTENT
            assert "classes.dex" in archive.namelist()


class TestVariants:
    def test_all_expands_to_content_variants(self):
        tester = repack.RepackTester(object(), "com.example.app", variants=("all",))
        assert tester.variants == [
            "asset", "dex", "resource", "manifest", "gadget"
        ]


class TestKeyAndConfig:
    def test_resolve_original_key(self, tmp_path):
        key = tmp_path / "original.jks"
        key.write_bytes(b"jks")
        path, mode, error = repack._resolve_keystore(
            str(key), "release", "kp", "sp"
        )
        assert path == str(key)
        assert mode == "original"
        assert not error

    def test_missing_original_key(self, tmp_path):
        path, mode, error = repack._resolve_keystore(
            str(tmp_path / "missing.jks"), "release", "kp", "sp"
        )
        assert path is None
        assert mode == "original"
        assert "não encontrado" in error

    def test_gadget_config_modes(self):
        listen = repack._gadget_config("listen", 27043, "pkg")
        wait = repack._gadget_config("wait", 27043, "pkg")
        script = repack._gadget_config(
            "script", 27043, "pkg", "/data/user/0/pkg/files/x.js"
        )
        assert listen["interaction"]["on_load"] == "resume"
        assert wait["interaction"]["on_load"] == "wait"
        assert script["interaction"]["type"] == "script"
        assert script["interaction"]["path"].endswith("/files/x.js")


class TestGadget:
    def test_inject_libs_and_config(self, tmp_path):
        source = tmp_path / "base.apk"
        with zipfile.ZipFile(source, "w") as archive:
            archive.writestr("AndroidManifest.xml", b"manifest")
        gadget = tmp_path / "libgadget.so"
        gadget.write_bytes(b"GADGET")
        output = tmp_path / "gadget.apk"
        ok, error = repack._inject_gadget_libs(
            str(source), str(output), str(gadget), "arm64-v8a", 27043
        )
        assert ok, error
        with zipfile.ZipFile(output) as archive:
            assert archive.read("lib/arm64-v8a/libgadget.so") == b"GADGET"
            config = archive.read("lib/arm64-v8a/libgadget.config.so")
        assert b'"port": 27043' in config
        assert b'"on_load": "resume"' in config

    def test_inject_script_mode(self, tmp_path):
        source = tmp_path / "base.apk"
        with zipfile.ZipFile(source, "w") as archive:
            archive.writestr("AndroidManifest.xml", b"manifest")
        gadget = tmp_path / "libgadget.so"
        gadget.write_bytes(b"GADGET")
        output = tmp_path / "gadget-script.apk"
        ok, error = repack._inject_gadget_libs(
            str(source), str(output), str(gadget), "arm64-v8a", 27043,
            mode="script", package_name="com.example.app",
            script=b"send('probe');",
        )
        assert ok, error
        with zipfile.ZipFile(output) as archive:
            config = archive.read(
                "lib/arm64-v8a/libgadget.config.so"
            )
            script = archive.read("assets/raspilot_gadget.js")
        assert b'"type": "script"' in config
        assert b"/data/user/0/com.example.app/files/raspilot-gadget.js" in config
        assert b"send('probe')" in script
        assert b"raspilot-gadget-ok" in script

    def test_ui_snapshot_marks_block_screen(self):
        class UIDM(FakeDM):
            def run_shell(self, command, timeout=20):
                if "uiautomator dump" in command:
                    return {
                        "ok": True,
                        "stdout": '<node text="App modified" />',
                        "stderr": "",
                    }
                return {"ok": True, "stdout": "", "stderr": ""}

        tester = repack.RepackTester(UIDM(), "com.example.app")
        ui = tester._ui_snapshot()
        assert ui["ui_blocked"] is True
        assert "app modified" in ui["ui_signals"]

    def test_resolve_gadget_for_abi(self, tmp_path, monkeypatch):
        gadget = tmp_path / "custom-arm64.so"
        gadget.write_bytes(b"G")
        monkeypatch.setattr(
            repack.glob, "glob",
            lambda pattern: [str(gadget)] if "arm64" in pattern else [],
        )
        resolved, error = repack._resolve_gadget(None, "arm64-v8a")
        assert resolved == str(gadget)
        assert not error

    def test_resolve_gadget_rejects_unknown_abi(self):
        resolved, error = repack._resolve_gadget(None, "mips")
        assert resolved is None
        assert "ABI" in error


class TestSignatureAndBaseline:
    def test_cert_digest(self):
        text = (
            "Signer #1 certificate DN: CN=Test\n"
            "Signer #1 certificate SHA-256 digest: ABCDEF0123\n"
        )
        assert repack._cert_digest(text) == "abcdef0123"
        assert repack._cert_digest("") == ""

    def test_sign_apk_uses_page_alignment(self, tmp_path, monkeypatch):
        calls = []

        def fake_run(cmd, timeout=300):
            calls.append(list(cmd))
            return True, ""

        monkeypatch.setattr(repack, "_run", fake_run)
        apk = tmp_path / "in.apk"
        apk.write_bytes(b"apk")
        ok, error = repack._sign_apk(
            str(apk),
            str(tmp_path / "out.apk"),
            "/tmp/key.jks",
            "/tmp/zipalign",
            "/tmp/apksigner",
        )
        assert ok, error
        align = next(cmd for cmd in calls if "-f" in cmd)
        assert "-p" in align
        assert any("-c" in cmd for cmd in calls)

    def test_zipalign_args_use_page_align_only_when_advertised(
        self, monkeypatch
    ):
        def fake_run(cmd, timeout=300):
            if cmd[-1] == "-h":
                return True, "  -P <pagesize>  align pages"
            return True, ""

        monkeypatch.setattr(repack, "_run", fake_run)
        args = repack._zipalign_sign_args(
            "/tmp/zipalign", "in.apk", "out.apk"
        )
        assert args[:4] == ["/tmp/zipalign", "-P", "16", "-p"]

        monkeypatch.setattr(
            repack, "_run", lambda cmd, timeout=300: (True, "usage")
        )
        args = repack._zipalign_sign_args(
            "/tmp/zipalign", "in.apk", "out.apk"
        )
        assert "-P" not in args

    def test_baseline_clean(self, tmp_path):
        apk = tmp_path / "base.apk"
        with zipfile.ZipFile(apk, "w") as archive:
            archive.writestr("classes.dex", b"dex")
            archive.writestr("AndroidManifest.xml", b"manifest")
        assert repack._baseline_markers(str(apk)) == []

    def test_baseline_detects_asset(self, tmp_path):
        apk = tmp_path / "base.apk"
        with zipfile.ZipFile(apk, "w") as archive:
            archive.writestr(repack.ASSET_NAME, b"x")
        assert repack.ASSET_NAME in repack._baseline_markers(str(apk))

    def test_baseline_detects_probe(self, tmp_path):
        apk = tmp_path / "base.apk"
        with zipfile.ZipFile(apk, "w") as archive:
            archive.writestr(
                "classes.dex", b"Lcom/raspilot/repack/Probe;"
            )
        markers = repack._baseline_markers(str(apk))
        assert any("Probe" in marker for marker in markers)


class TestInterpret:
    def _tester(self, variants=("asset", "dex")):
        return repack.RepackTester(
            FakeDM(), "com.example.app", variants=variants
        )

    def test_vulnerable_when_all_content_variants_survive(self):
        result = self._tester()._interpret(
            {
                "original": _obs("original"),
                "resigned": _obs("resigned"),
                "rebuilt": _obs("rebuilt"),
                "asset": _obs("asset"),
                "dex": _obs("dex"),
            },
            {},
        )
        assert result["status_hint"] == "FALHOU"
        assert result["tamper_detected"] is False
        assert result["bypass_successful"] is True
        assert result["attribution"] == "none"

    def test_detected_when_content_variant_dies(self):
        result = self._tester()._interpret(
            {
                "original": _obs("original"),
                "resigned": _obs("resigned"),
                "rebuilt": _obs("rebuilt"),
                "asset": _obs("asset"),
                "dex": _obs("dex", usable=False),
            },
            {},
        )
        assert result["status_hint"] == "OK"
        assert result["tamper_detected"] is True
        assert result["bypass_successful"] is False
        assert result["attribution"] == "content"

    def test_signature_control_death_is_detection(self):
        result = self._tester()._interpret(
            {
                "original": _obs("original"),
                "resigned": _obs("resigned", usable=False),
                "rebuilt": _obs("rebuilt"),
                "asset": _obs("asset", usable=False),
            },
            {},
        )
        assert result["status_hint"] == "OK"
        assert result["attribution"] == "signature/content"

    def test_rebuild_control_death_is_tooling(self):
        result = self._tester()._interpret(
            {
                "original": _obs("original"),
                "resigned": _obs("resigned"),
                "rebuilt": _obs("rebuilt", usable=False),
                "dex": _obs("dex", usable=False),
            },
            {},
        )
        assert result["status_hint"] == "SKIP"
        assert result["attribution"] == "tooling"
        assert result["tamper_detected"] is None

    def test_resigned_alive_without_focus_is_inconclusive(self):
        resigned = _obs("resigned", usable=False)
        resigned["alive"] = True
        result = self._tester()._interpret(
            {
                "original": _obs("original"),
                "resigned": resigned,
                "rebuilt": _obs("rebuilt"),
                "asset": _obs("asset"),
            },
            {},
        )
        assert result["status_hint"] == "SKIP"
        assert result["attribution"] == "inconclusive"

    def test_content_alive_without_focus_is_inconclusive(self):
        asset = _obs("asset", usable=False)
        asset["alive"] = True
        result = self._tester()._interpret(
            {
                "original": _obs("original"),
                "resigned": _obs("resigned"),
                "rebuilt": _obs("rebuilt"),
                "asset": asset,
            },
            {},
        )
        assert result["status_hint"] == "SKIP"
        assert result["attribution"] == "inconclusive"

    def test_gadget_loaded_but_not_connected_is_inconclusive(self):
        gadget = _obs("gadget")
        gadget["gadget_loaded"] = True
        gadget["gadget_connected"] = False
        result = self._tester(("gadget",))._interpret(
            {
                "original": _obs("original"),
                "resigned": _obs("resigned"),
                "rebuilt": _obs("rebuilt"),
                "gadget": gadget,
            },
            {},
        )
        assert result["status_hint"] == "SKIP"
        assert result["attribution"] == "inconclusive"

    def test_gadget_without_load_is_inconclusive(self):
        gadget = _obs("gadget")
        gadget["gadget_loaded"] = False
        gadget["gadget_connected"] = False
        result = self._tester(("gadget",))._interpret(
            {
                "original": _obs("original"),
                "resigned": _obs("resigned"),
                "rebuilt": _obs("rebuilt"),
                "gadget": gadget,
            },
            {},
        )
        assert result["status_hint"] == "SKIP"
        assert result["attribution"] == "inconclusive"

    def test_gadget_loaded_is_bypass(self):
        gadget = _obs("gadget")
        gadget["gadget_loaded"] = True
        gadget["gadget_connected"] = True
        result = self._tester(("gadget",))._interpret(
            {
                "original": _obs("original"),
                "resigned": _obs("resigned"),
                "rebuilt": _obs("rebuilt"),
                "gadget": gadget,
            },
            {},
        )
        assert result["status_hint"] == "FALHOU"
        assert result["bypass_successful"] is True

    def test_gadget_control_death_is_detection(self):
        control = _obs("gadget-control", usable=False)
        control["alive"] = False
        result = self._tester(("gadget",))._interpret(
            {
                "original": _obs("original"),
                "resigned": _obs("resigned"),
                "rebuilt": _obs("rebuilt"),
                "gadget-control": control,
            },
            {},
        )
        assert result["status_hint"] == "OK"
        assert result["attribution"] == "content"
        assert result["tamper_detected"] is True

    def test_gadget_death_without_load_is_payload_failure(self):
        gadget = _obs("gadget", usable=False)
        gadget["alive"] = False
        gadget["gadget_loaded"] = False
        gadget["gadget_connected"] = False
        result = self._tester(("gadget",))._interpret(
            {
                "original": _obs("original"),
                "resigned": _obs("resigned"),
                "rebuilt": _obs("rebuilt"),
                "gadget": gadget,
            },
            {},
        )
        assert result["status_hint"] == "SKIP"
        assert result["attribution"] == "payload"
        assert result["tamper_detected"] is None

    def test_gadget_death_after_script_is_detection(self):
        gadget = _obs("gadget", usable=False)
        gadget["alive"] = False
        gadget["gadget_loaded"] = True
        gadget["gadget_connected"] = False
        gadget["gadget_script_ran"] = True
        result = self._tester(("gadget",))._interpret(
            {
                "original": _obs("original"),
                "resigned": _obs("resigned"),
                "rebuilt": _obs("rebuilt"),
                "gadget": gadget,
            },
            {},
        )
        assert result["status_hint"] == "OK"
        assert result["tamper_detected"] is True

    def test_gadget_death_after_load_is_detection(self):
        gadget = _obs("gadget", usable=False)
        gadget["alive"] = False
        gadget["gadget_loaded"] = True
        gadget["gadget_connected"] = True
        result = self._tester(("gadget",))._interpret(
            {
                "original": _obs("original"),
                "resigned": _obs("resigned"),
                "rebuilt": _obs("rebuilt"),
                "gadget": gadget,
            },
            {},
        )
        assert result["status_hint"] == "OK"
        assert result["attribution"] == "content"
        assert result["tamper_detected"] is True

    def test_original_not_usable_is_inconclusive(self):
        result = self._tester()._interpret(
            {"original": _obs("original", usable=False)}, {}
        )
        assert result["status_hint"] == "SKIP"
        assert result["tamper_detected"] is None

    def test_same_signer_control_is_baseline(self):
        result = self._tester()._interpret(
            {
                "original": _obs("original"),
                "resigned": _obs("resigned"),
                "rebuilt": _obs("rebuilt"),
                "asset": _obs("asset"),
                "dex": _obs("dex"),
            },
            {},
            signature_mode="debug",
            cert_before="aaaa",
            cert_control="aaaa",
        )
        assert result["status_hint"] == "SKIP"
        assert result["attribution"] == "baseline"
        assert result["tamper_detected"] is None
        assert result["signature_changed"] is False

    def test_original_key_death_is_tooling(self):
        result = self._tester()._interpret(
            {
                "original": _obs("original"),
                "resigned": _obs("resigned", usable=False),
                "rebuilt": _obs("rebuilt"),
                "asset": _obs("asset"),
                "dex": _obs("dex"),
            },
            {},
            signature_mode="original",
            cert_before="aaaa",
            cert_control="aaaa",
        )
        assert result["status_hint"] == "SKIP"
        assert result["attribution"] == "tooling"
        assert result["tamper_detected"] is None

    def test_changed_signer_death_is_detection(self):
        result = self._tester()._interpret(
            {
                "original": _obs("original"),
                "resigned": _obs("resigned", usable=False),
                "rebuilt": _obs("rebuilt"),
                "asset": _obs("asset"),
                "dex": _obs("dex"),
            },
            {},
            signature_mode="debug",
            cert_before="aaaa",
            cert_control="bbbb",
        )
        assert result["status_hint"] == "OK"
        assert result["attribution"] == "signature"
        assert result["tamper_detected"] is True

    def test_rebuilt_death_does_not_mask_signature_detection(self):
        result = self._tester()._interpret(
            {
                "original": _obs("original"),
                "resigned": _obs("resigned", usable=False),
                "rebuilt": _obs("rebuilt", usable=False),
                "asset": _obs("asset"),
                "dex": _obs("dex"),
            },
            {},
            signature_mode="debug",
            cert_before="aaaa",
            cert_control="bbbb",
        )
        assert result["status_hint"] == "OK"
        assert result["attribution"] == "signature"
        assert result["tamper_detected"] is True


    def test_gadget_failure_does_not_mask_usable_content(self):
        gadget = _obs("gadget", usable=False)
        gadget.update({
            "alive": False,
            "gadget_loaded": False,
            "gadget_connected": False,
            "gadget_script_ran": False,
        })
        result = self._tester(("asset", "dex", "gadget"))._interpret(
            {
                "original": _obs("original"),
                "resigned": _obs("resigned"),
                "rebuilt": _obs("rebuilt"),
                "asset": _obs("asset"),
                "dex": _obs("dex"),
                "gadget": gadget,
            },
            {},
        )
        assert result["status_hint"] == "FALHOU"
        assert result["bypass_successful"] is True
        assert result["attribution"] == "none"

    def test_gadget_connect_failure_does_not_mask_usable_content(self):
        gadget = _obs("gadget", usable=False)
        gadget.update({
            "alive": True,
            "gadget_loaded": True,
            "gadget_connected": False,
            "gadget_script_ran": False,
        })
        result = self._tester(("asset", "gadget"))._interpret(
            {
                "original": _obs("original"),
                "resigned": _obs("resigned"),
                "rebuilt": _obs("rebuilt"),
                "asset": _obs("asset"),
                "gadget": gadget,
            },
            {},
        )
        assert result["status_hint"] == "FALHOU"
        assert result["bypass_successful"] is True

    def test_gadget_only_load_failure_stays_inconclusive(self):
        gadget = _obs("gadget", usable=False)
        gadget.update({
            "alive": True,
            "gadget_loaded": False,
            "gadget_connected": False,
            "gadget_script_ran": False,
        })
        result = self._tester(("gadget",))._interpret(
            {
                "original": _obs("original"),
                "resigned": _obs("resigned"),
                "rebuilt": _obs("rebuilt"),
                "gadget": gadget,
            },
            {},
        )
        assert result["status_hint"] == "SKIP"
        assert result["bypass_successful"] is None

    def test_gadget_control_without_focus_does_not_mask_content(self):
        control = _obs("gadget-control", usable=False)
        control["alive"] = True
        result = self._tester(("asset", "gadget"))._interpret(
            {
                "original": _obs("original"),
                "resigned": _obs("resigned"),
                "rebuilt": _obs("rebuilt"),
                "asset": _obs("asset"),
                "gadget-control": control,
            },
            {},
        )
        assert result["status_hint"] == "FALHOU"
        assert result["bypass_successful"] is True

    def test_ui_blocked_on_target_is_content_detection(self):
        asset = _obs("asset")
        asset["ui"] = {
            "ui_blocked": True,
            "focus_package": "com.example.app",
            "ui_signals": ["app modified"],
        }
        result = self._tester(("asset",))._interpret(
            {
                "original": _obs("original"),
                "resigned": _obs("resigned"),
                "asset": asset,
            },
            {},
        )
        assert result["status_hint"] == "OK"
        assert result["tamper_detected"] is True
        assert result["attribution"] == "content"

class TestObserve:
    def test_observe_has_ui_and_signals(self):
        tester = repack.RepackTester(FakeDM(), "com.example.app", window=1)
        observation = tester._observe("original")
        assert observation["alive"] is True
        assert "ui" in observation
        assert "signals" in observation
        assert observation["usable"] is True


class TestRunFlow:
    def _tester(self, tmp_path):
        return repack.RepackTester(
            FakeDM(),
            "com.example.app",
            output_dir=str(tmp_path),
            variants=("asset", "dex"),
            allow_reinstall=True,
            keep_artifacts=True,
        )

    def test_full_matrix_and_restore(self, tmp_path, monkeypatch):
        tester = self._tester(tmp_path)
        observations = iter([
            _obs("original"),
            _obs("resigned"),
            _obs("rebuilt"),
            _obs("asset"),
            _obs("dex", usable=False),
        ])
        installed = []
        monkeypatch.setattr(repack, "_keystore", lambda *a, **k: ("/tmp/k.jks", ""))
        monkeypatch.setattr(
            repack, "_find_tool", lambda name, env_var=None: f"/tmp/{name}"
        )
        monkeypatch.setattr(repack.shutil, "which", lambda name: "/tmp/apktool")
        monkeypatch.setattr(repack, "_signature", lambda *a, **k: "cert")
        monkeypatch.setattr(tester, "_apks", lambda dest: ["/tmp/base.apk"])
        monkeypatch.setattr(
            tester, "_build",
            lambda *a, **k: (
                {
                    "resigned": ["/tmp/resigned.apk"],
                    "rebuilt": ["/tmp/rebuilt.apk"],
                    "asset": ["/tmp/asset.apk"],
                    "dex": ["/tmp/dex.apk"],
                },
                {},
            ),
        )
        monkeypatch.setattr(tester, "_observe", lambda label: next(observations))
        monkeypatch.setattr(tester, "_installer_name", lambda: "com.android.vending")
        monkeypatch.setattr(
            tester, "_install", lambda apks, replace=True: (installed.append(apks), (True, "ok"))[1]
        )
        monkeypatch.setattr(tester, "_uninstall", lambda: (True, "ok"))
        result = tester.run()
        assert result["tamper_detected"] is True
        assert result["bypass_successful"] is False
        assert result["status_hint"] == "OK"
        assert result["probe_method"] == "repack"
        assert result["restore"]["ok"] is True
        assert any("/tmp/base.apk" in item for item in installed)

    def test_requires_reinstall_permission(self, tmp_path):
        tester = repack.RepackTester(
            FakeDM(), "com.example.app", output_dir=str(tmp_path)
        )
        result = tester.run()
        assert result["status_hint"] == "SKIP"
        assert "--tamper-allow-reinstall" in result["skipped_reason"]

    def test_contaminated_baseline_is_skipped(self, tmp_path, monkeypatch):
        tester = self._tester(tmp_path)
        apk = tmp_path / "contaminated.apk"
        with zipfile.ZipFile(apk, "w") as archive:
            archive.writestr(repack.ASSET_NAME, b"x")
        monkeypatch.setattr(
            repack, "_keystore", lambda *a, **k: ("/tmp/k.jks", "")
        )
        monkeypatch.setattr(
            repack, "_find_tool", lambda name, env_var=None: f"/tmp/{name}"
        )
        monkeypatch.setattr(
            repack.shutil, "which", lambda name: "/tmp/apktool"
        )
        monkeypatch.setattr(tester, "_apks", lambda dest: [str(apk)])
        uninstall = mock.Mock(return_value=(True, "ok"))
        monkeypatch.setattr(tester, "_uninstall", uninstall)
        result = tester.run()
        assert result["status_hint"] == "SKIP"
        assert result["attribution"] == "baseline"
        assert result["baseline_markers"]
        uninstall.assert_not_called()

    def test_apk_path_is_installed_before_original(self, tmp_path, monkeypatch):
        apk = tmp_path / "base.apk"
        with zipfile.ZipFile(apk, "w") as archive:
            archive.writestr("classes.dex", b"dex")
        tester = repack.RepackTester(
            FakeDM(),
            "com.example.app",
            apk_path=str(apk),
            output_dir=str(tmp_path),
            variants=("asset",),
            allow_reinstall=True,
            keep_artifacts=True,
        )
        events = []
        monkeypatch.setattr(
            repack, "_keystore", lambda *a, **k: ("/tmp/k.jks", "")
        )
        monkeypatch.setattr(
            repack, "_find_tool", lambda name, env_var=None: f"/tmp/{name}"
        )
        monkeypatch.setattr(
            repack.shutil, "which", lambda name: "/tmp/apktool"
        )
        monkeypatch.setattr(repack, "_signature", lambda *a, **k: "cert")
        monkeypatch.setattr(
            repack, "_apk_package", lambda *a, **k: "com.example.app"
        )
        monkeypatch.setattr(tester, "_apks", lambda dest: [str(apk)])
        monkeypatch.setattr(
            tester,
            "_build",
            lambda *a, **k: (
                {"resigned": ["/tmp/r.apk"], "asset": ["/tmp/a.apk"]},
                {},
            ),
        )
        monkeypatch.setattr(
            tester,
            "_install",
            lambda apks, replace=True: (
                events.append(("install", list(apks))), (True, "ok")
            )[1],
        )
        monkeypatch.setattr(
            tester,
            "_uninstall",
            lambda: (events.append(("uninstall",)), (True, "ok"))[1],
        )
        observations = {
            "original": _obs("original"),
            "resigned": _obs("resigned"),
            "asset": _obs("asset"),
        }
        monkeypatch.setattr(
            tester,
            "_observe",
            lambda label: (
                events.append(("observe", label)), observations[label]
            )[1],
        )
        result = tester.run()
        assert events[:3] == [
            ("uninstall",),
            ("install", [str(apk)]),
            ("observe", "original"),
        ]
        assert result["apk_path"] == str(apk)
        assert result["success"] is True

    def test_apk_path_package_mismatch(self, tmp_path, monkeypatch):
        apk = tmp_path / "base.apk"
        with zipfile.ZipFile(apk, "w") as archive:
            archive.writestr("classes.dex", b"dex")
        tester = repack.RepackTester(
            FakeDM(),
            "com.example.app",
            apk_path=str(apk),
            output_dir=str(tmp_path),
            variants=("asset",),
            allow_reinstall=True,
            keep_artifacts=True,
        )
        monkeypatch.setattr(
            repack, "_keystore", lambda *a, **k: ("/tmp/k.jks", "")
        )
        monkeypatch.setattr(
            repack, "_find_tool", lambda name, env_var=None: f"/tmp/{name}"
        )
        monkeypatch.setattr(
            repack.shutil, "which", lambda name: "/tmp/apktool"
        )
        monkeypatch.setattr(
            repack, "_apk_package", lambda *a, **k: "com.other.app"
        )
        monkeypatch.setattr(tester, "_apks", lambda dest: [str(apk)])
        uninstall = mock.Mock(return_value=(True, "ok"))
        monkeypatch.setattr(tester, "_uninstall", uninstall)
        result = tester.run()
        assert result["status_hint"] == "ERROR"
        assert "com.other.app" in result["skipped_reason"]
        uninstall.assert_not_called()

    def test_apk_path_requires_aapt2(self, tmp_path, monkeypatch):
        apk = tmp_path / "base.apk"
        apk.write_bytes(b"apk")
        tester = repack.RepackTester(
            FakeDM(),
            "com.example.app",
            apk_path=str(apk),
            output_dir=str(tmp_path),
            variants=("asset",),
            allow_reinstall=True,
        )
        monkeypatch.setattr(
            repack, "_keystore", lambda *a, **k: ("/tmp/k.jks", "")
        )
        monkeypatch.setattr(
            repack,
            "_find_tool",
            lambda name, env_var=None: (
                None if name == "aapt2" else f"/tmp/{name}"
            ),
        )
        monkeypatch.setattr(
            repack.shutil, "which", lambda name: "/tmp/apktool"
        )
        result = tester.run()
        assert result["status_hint"] == "ERROR"
        assert "aapt2" in result["skipped_reason"]

    def test_apk_path_unreadable_package_is_rejected(
        self, tmp_path, monkeypatch
    ):
        apk = tmp_path / "base.apk"
        with zipfile.ZipFile(apk, "w") as archive:
            archive.writestr("classes.dex", b"dex")
        tester = repack.RepackTester(
            FakeDM(),
            "com.example.app",
            apk_path=str(apk),
            output_dir=str(tmp_path),
            variants=("asset",),
            allow_reinstall=True,
            keep_artifacts=True,
        )
        monkeypatch.setattr(
            repack, "_keystore", lambda *a, **k: ("/tmp/k.jks", "")
        )
        monkeypatch.setattr(
            repack, "_find_tool", lambda name, env_var=None: f"/tmp/{name}"
        )
        monkeypatch.setattr(
            repack.shutil, "which", lambda name: "/tmp/apktool"
        )
        monkeypatch.setattr(repack, "_apk_package", lambda *a, **k: "")
        monkeypatch.setattr(tester, "_apks", lambda dest: [str(apk)])
        uninstall = mock.Mock(return_value=(True, "ok"))
        monkeypatch.setattr(tester, "_uninstall", uninstall)
        result = tester.run()
        assert result["status_hint"] == "ERROR"
        assert "package name" in result["skipped_reason"]
        uninstall.assert_not_called()

    def test_uninstall_failure_aborts_and_restores_original(
        self, tmp_path, monkeypatch
    ):
        apk = tmp_path / "base.apk"
        with zipfile.ZipFile(apk, "w") as archive:
            archive.writestr("classes.dex", b"dex")
        tester = self._tester(tmp_path)
        installed = []
        monkeypatch.setattr(
            repack, "_keystore", lambda *a, **k: ("/tmp/k.jks", "")
        )
        monkeypatch.setattr(
            repack, "_find_tool", lambda name, env_var=None: f"/tmp/{name}"
        )
        monkeypatch.setattr(
            repack.shutil, "which", lambda name: "/tmp/apktool"
        )
        monkeypatch.setattr(repack, "_signature", lambda *a, **k: "cert")
        monkeypatch.setattr(tester, "_apks", lambda dest: [str(apk)])
        monkeypatch.setattr(
            tester,
            "_build",
            lambda *a, **k: (
                {"resigned": ["/tmp/r.apk"], "asset": ["/tmp/a.apk"]},
                {},
            ),
        )
        monkeypatch.setattr(
            tester,
            "_install",
            lambda apks, replace=True: (
                installed.append(list(apks)), (True, "ok")
            )[1],
        )
        monkeypatch.setattr(
            tester,
            "_uninstall",
            lambda: (False, "Failure [DELETE_FAILED_INTERNAL_ERROR]"),
        )
        monkeypatch.setattr(tester, "_observe", lambda label: _obs(label))
        result = tester.run()
        assert result["status_hint"] == "ERROR"
        assert "desinstalar" in result["skipped_reason"]
        assert [str(apk)] in installed
        assert ["/tmp/r.apk"] not in installed
        assert ["/tmp/a.apk"] not in installed


class TestBuildSplits:
    def test_split_sign_failure_aborts_entire_build(self, tmp_path, monkeypatch):
        tester = repack.RepackTester(
            FakeDM(), "com.example.app", variants=("asset", "dex")
        )
        base = tmp_path / "base.apk"
        split = tmp_path / "split_config.arm64_v8a.apk"
        base.write_bytes(b"base")
        split.write_bytes(b"split")
        apktool_modify = mock.Mock(return_value=(True, ""))

        def fake_sign(apk, output, *args, **kwargs):
            if apk == str(split):
                return False, "falha ao assinar split"
            Path(output).write_bytes(b"signed")
            return True, ""

        monkeypatch.setattr(repack, "_sign_apk", fake_sign)
        monkeypatch.setattr(repack, "_apktool_modify", apktool_modify)
        built, errors = tester._build(
            [str(base), str(split)],
            str(tmp_path),
            "/tmp/key.jks",
            "/tmp/zipalign",
            "/tmp/apksigner",
            "/tmp/apktool",
        )
        assert "splits" in errors
        assert built == {}
        assert "resigned" not in built
        apktool_modify.assert_not_called()


class TestSplitInput:
    def _tooling(self, monkeypatch):
        monkeypatch.setattr(
            repack, "_keystore", lambda *a, **k: ("/tmp/k.jks", "")
        )
        monkeypatch.setattr(
            repack, "_find_tool", lambda name, env_var=None: f"/tmp/{name}"
        )
        monkeypatch.setattr(
            repack.shutil, "which", lambda name: "/tmp/apktool"
        )
        monkeypatch.setattr(
            repack, "_apk_package", lambda *a, **k: "com.example.app"
        )
        monkeypatch.setattr(repack, "_signature", lambda *a, **k: "cert")

    def test_base_only_apk_is_rejected_before_uninstall(
        self, tmp_path, monkeypatch
    ):
        apk = tmp_path / "base.apk"
        with zipfile.ZipFile(apk, "w") as archive:
            archive.writestr("classes.dex", b"dex")
        tester = repack.RepackTester(
            FakeDM(),
            "com.example.app",
            apk_path=str(apk),
            output_dir=str(tmp_path),
            variants=("asset",),
            allow_reinstall=True,
            keep_artifacts=True,
        )
        self._tooling(monkeypatch)
        monkeypatch.setattr(
            repack,
            "_apk_split_requirements",
            lambda apk, aapt2: (True, ["config.arm64_v8a"]),
        )
        monkeypatch.setattr(tester, "_apks", lambda dest: [str(apk)])
        uninstall = mock.Mock(return_value=(True, "ok"))
        monkeypatch.setattr(tester, "_uninstall", uninstall)
        result = tester.run()
        assert result["status_hint"] == "ERROR"
        assert "split" in result["skipped_reason"].lower()
        uninstall.assert_not_called()

    def test_full_split_directory_is_accepted(self, tmp_path, monkeypatch):
        apk_dir = tmp_path / "splits"
        apk_dir.mkdir()
        base = apk_dir / "base.apk"
        split = apk_dir / "split_config.arm64_v8a.apk"
        base.write_bytes(b"base")
        split.write_bytes(b"split")
        tester = repack.RepackTester(
            FakeDM(), "com.example.app", apk_path=str(apk_dir)
        )
        monkeypatch.setattr(
            repack,
            "_apk_split_requirements",
            lambda apk, aapt2: (True, ["config.arm64_v8a"]),
        )
        assert tester._validate_apk_input([str(base), str(split)], None) == ""

    def test_directory_without_base_is_rejected(self, tmp_path):
        apk_dir = tmp_path / "splits"
        apk_dir.mkdir()
        (apk_dir / "split_config.arm64_v8a.apk").write_bytes(b"split")
        tester = repack.RepackTester(
            FakeDM(), "com.example.app", apk_path=str(apk_dir)
        )
        assert tester._apks(str(tmp_path / "dest")) == []
        assert "base.apk" in tester._input_error


class _PsDM(FakeDM):
    def __init__(self, pidof="", ps_columns="", ps_plain=""):
        super().__init__()
        self.pidof = pidof
        self.ps_columns = ps_columns
        self.ps_plain = ps_plain
        self.get_app_pid = mock.Mock(return_value=999)

    def run_shell(self, command, timeout=20):
        if command.startswith("pidof "):
            return {"ok": True, "stdout": self.pidof, "stderr": ""}
        if "-o PID,NAME" in command:
            return {"ok": True, "stdout": self.ps_columns, "stderr": ""}
        if command.strip().startswith("ps -A"):
            return {"ok": True, "stdout": self.ps_plain, "stderr": ""}
        return super().run_shell(command, timeout=timeout)


class TestAppPids:
    def test_stale_get_app_pid_is_not_alive(self):
        dm = _PsDM(pidof="", ps_columns="PID NAME\n")
        tester = repack.RepackTester(dm, "com.example.app")
        assert tester._app_pids() == []
        dm.get_app_pid.assert_not_called()

    def test_ps_exact_package_counts(self):
        dm = _PsDM(
            pidof="", ps_columns="PID NAME\n4321 com.example.app\n"
        )
        tester = repack.RepackTester(dm, "com.example.app")
        assert tester._app_pids() == [4321]

    def test_ps_substring_package_does_not_count(self):
        dm = _PsDM(
            pidof="",
            ps_columns=(
                "PID NAME\n"
                "4322 com.example.appother\n"
                "4323 com.example.app:remote\n"
            ),
        )
        tester = repack.RepackTester(dm, "com.example.app")
        pids = tester._app_pids()
        assert pids == [4323]
        assert 4322 not in pids


class _FocusDM(FakeDM):
    def __init__(self, focus="com.example.app/com.example.app.MainActivity",
                 ready=(True, True), ui_text=""):
        super().__init__()
        self.focus = focus
        self.ready = iter(ready)
        self.ui_text = ui_text
        self.wait_calls = []

    def run_shell(self, command, timeout=20):
        if "dumpsys window" in command:
            return {
                "ok": True,
                "stdout": (
                    f"mCurrentFocus=Window{{abc u0 {self.focus}}}"
                ),
                "stderr": "",
            }
        if "uiautomator dump" in command and self.ui_text:
            return {"ok": True, "stdout": self.ui_text, "stderr": ""}
        return super().run_shell(command, timeout=timeout)

    def wait_for_app_ready(self, package, timeout=2, pid=None):
        self.wait_calls.append((package, timeout, pid))
        try:
            return next(self.ready)
        except StopIteration:
            return True


class TestFocusAndUi:
    def test_live_backgrounded_app_is_not_usable(self, monkeypatch):
        monkeypatch.setattr(repack.time, "sleep", lambda seconds: None)
        dm = _FocusDM(ready=(True, False))
        tester = repack.RepackTester(dm, "com.example.app", window=1)
        observation = tester._observe("original")
        assert observation["foreground"] is True
        assert observation["foreground_at_end"] is False
        assert observation["usable"] is False
        assert dm.wait_calls
        assert all(call[2] == 123 for call in dm.wait_calls)

    def test_foreign_focus_is_not_target(self, monkeypatch):
        monkeypatch.setattr(repack.time, "sleep", lambda seconds: None)
        dm = _FocusDM(
            focus="com.example.appother/com.example.appother.MainActivity"
        )
        tester = repack.RepackTester(dm, "com.example.app", window=1)
        observation = tester._observe("original")
        assert observation["foreground"] is False
        assert observation["usable"] is False

    def test_foreign_ui_is_not_attributed_to_target(self):
        dm = _FocusDM(
            focus="com.example.appother/com.example.appother.MainActivity",
            ui_text='<node text="App modified" />',
        )
        tester = repack.RepackTester(dm, "com.example.app")
        ui = tester._ui_snapshot()
        assert ui["ui_blocked"] is False
        assert ui["foreign_ui"] is True
        assert ui["focus_package"] == "com.example.appother"
        assert ui["package"] == "com.example.app"


class TestDexDecodeReuse:
    def test_dex_pair_decodes_only_once(self, tmp_path, monkeypatch):
        base = tmp_path / "base.apk"
        base.write_bytes(b"apk")
        calls = []

        def fake_run(cmd, timeout=300):
            calls.append(list(cmd))
            return True, ""

        monkeypatch.setattr(repack, "_run", fake_run)
        ok, error = repack._apktool_modify_pair(
            str(base),
            str(tmp_path / "control.apk"),
            str(tmp_path / "dex.apk"),
            str(tmp_path),
            "dex",
            "/tmp/apktool",
            300,
        )
        assert ok, error
        decodes = [cmd for cmd in calls if "d" in cmd]
        builds = [cmd for cmd in calls if "b" in cmd]
        assert len(decodes) == 1
        assert len(builds) == 2


class TestRestoreArtifacts:
    def test_restore_failure_retains_artifacts(self, tmp_path, monkeypatch):
        apk = tmp_path / "base.apk"
        with zipfile.ZipFile(apk, "w") as archive:
            archive.writestr("classes.dex", b"dex")
        tester = repack.RepackTester(
            FakeDM(),
            "com.example.app",
            output_dir=str(tmp_path),
            variants=("asset",),
            allow_reinstall=True,
            keep_artifacts=False,
        )
        observations = iter([
            _obs("original"),
            _obs("resigned"),
            _obs("asset"),
        ])
        monkeypatch.setattr(
            repack, "_keystore", lambda *a, **k: ("/tmp/k.jks", "")
        )
        monkeypatch.setattr(
            repack, "_find_tool", lambda name, env_var=None: f"/tmp/{name}"
        )
        monkeypatch.setattr(
            repack.shutil, "which", lambda name: "/tmp/apktool"
        )
        monkeypatch.setattr(repack, "_signature", lambda *a, **k: "cert")
        monkeypatch.setattr(tester, "_apks", lambda dest: [str(apk)])
        monkeypatch.setattr(
            tester,
            "_build",
            lambda *a, **k: (
                {"resigned": ["/tmp/r.apk"], "asset": ["/tmp/a.apk"]},
                {},
            ),
        )
        monkeypatch.setattr(tester, "_observe", lambda label: next(observations))
        monkeypatch.setattr(tester, "_installer_name", lambda: None)
        monkeypatch.setattr(tester, "_uninstall", lambda: (True, "ok"))

        def fake_install(apks, replace=True):
            if list(apks) == [str(apk)]:
                return False, "restore failed"
            return True, "ok"

        monkeypatch.setattr(tester, "_install", fake_install)
        result = tester.run()
        assert result["restore"]["ok"] is False
        assert result["restore_failed"] is True
        assert result["artifacts"]["retained"] is True
        directory = result["artifacts"]["directory"]
        assert directory
        assert Path(directory).is_dir()
