"""Testes da camada de análise estática do APK.

Cobrem o adaptador do ASC, o cache, o fallback por assinaturas e a
integração conservadora com os checks (N/A x FALHOU).
"""

from __future__ import annotations

import json
import zipfile
from unittest import mock

import pytest

from checks.anti_frida import AntiFridaCheck
from checks.anti_hooking import AntiHookingCheck
from checks.anti_root import AntiRootCheck
from checks.ssl_pinning import SSLPinningCheck
from checks.static import (
    app_owned_targets,
    build_static_profile,
    merge_pinning_detection,
    merge_signature_detection,
    vector_view,
)
from checks.static import profile as static_profile_module
from checks.static.engine import AscEngine, parse_findrefs
from reporter import Reporter


def _make_apk(path, blobs):
    """Cria um APK zip mínimo com as entradas informadas."""
    with zipfile.ZipFile(path, "w") as archive:
        for name, data in blobs.items():
            archive.writestr(name, data)
    return str(path)


def _asc_stub(hits=None, classes=None):
    """ASC falso que devolve hits por valor de consulta e registra chamadas."""
    class FakeAsc:
        version = "0.1.2.post3"
        calls = []

        def __init__(self, *args, **kwargs):
            pass

        def get_manifest(self, path, timeout=None):
            return {
                "ok": True,
                "stdout": '<manifest package="com.example.app"></manifest>',
                "stderr": "",
                "rc": 0,
                "cmd": [],
                "cached": False,
            }

        def list_classes(self, path, prefix=None, timeout=None):
            return {
                "ok": True,
                "stdout": "\n".join(classes or []),
                "stderr": "",
                "rc": 0,
                "cmd": [],
                "cached": False,
            }

        def parse_classes(self, result):
            return [
                line.strip()
                for line in (result.get("stdout") or "").splitlines()
                if line.strip()
            ]

        def find_refs_parsed(
            self,
            path,
            kind,
            value=None,
            class_name=None,
            fuzzy_class=False,
            timeout=None,
        ):
            FakeAsc.calls.append((kind, value, class_name))
            return {
                "ok": True,
                "hits": list((hits or {}).get(value, [])),
                "error": None,
            }

    return FakeAsc


def _profile(vector, present=True, findings=None, confidence="high"):
    """Perfil estático mínimo para testes de integração."""
    findings = findings or [
        {
            "vector": vector,
            "source": "asc",
            "kind": "string_ref",
            "value": "x",
            "evidence": f"Lcom/x;->check referencia x ({vector})",
            "confidence": confidence,
            "class": "Lcom/x;",
            "method": "check",
            "label": "checagem",
        }
    ]
    return {
        "available": True,
        "engine": "asc",
        "version": "0.1.2.post3",
        "package": "com.example.app",
        "vectors": {
            vector: {
                "present": present,
                "confidence": confidence if present else "none",
                "findings": findings if present else [],
                "total": len(findings) if present else 0,
                "sources": ["asc"],
                "techniques": ["checagem"] if present else [],
            }
        },
        "coverage": {
            vector: {
                "bypass_hooks": ["hook"],
                "possible_gaps": ["possível checagem nativa"] if present else [],
                "static_present": present,
            }
        },
        "manifest": {"available": True, "package": "com.example.app"},
        "rasp_sdks": [],
        "classes_count": 1,
        "summary": {
            "available": True,
            "engine": "asc",
            "vectors_present": [vector] if present else [],
            "vectors": {},
        },
        "limitations": [],
        "errors": [],
        "timestamp": "2026-10-26T00:00:00+00:00",
        "cached": False,
    }


class TestAscParsing:
    """Parsing da saída textual do ASC."""

    def test_parse_findrefs_method(self):
        stdout = (
            "classes.dex | Lcom/x;->check | matched=(frida)\n"
            "classes2.dex | Lcom/y;->run | matched=(/proc/self/maps)\n"
        )
        hits = parse_findrefs(stdout)
        assert hits[0]["class"] == "Lcom/x;"
        assert hits[0]["method"] == "check"
        assert hits[1]["dex"] == "classes2.dex"

    def test_parse_findrefs_extends(self):
        stdout = "classes.dex | Lcom/x; extends Lcom/y;\n"
        hits = parse_findrefs(stdout)
        assert hits[0]["class"] == "Lcom/x;"
        assert hits[0]["method"] == ""

    def test_parse_findrefs_ignores_noise(self):
        assert parse_findrefs("sem separador\n\n") == []


class TestAscCache:
    """Cache em disco e memoização do adaptador."""

    def test_cache_avoids_second_subprocess(self, tmp_path, monkeypatch):
        monkeypatch.setenv("RASPILOT_STATIC_CACHE_DIR", str(tmp_path / "cache"))
        apk = _make_apk(tmp_path / "app.apk", {"classes.dex": b"dex"})
        engine = AscEngine(cache=True)
        engine._execute = mock.Mock(
            return_value={
                "ok": True,
                "rc": 0,
                "stdout": "<manifest package=\"com.x\"/>",
                "stderr": "",
                "cmd": [],
                "cached": False,
            }
        )
        first = engine.get_manifest(apk)
        second = engine.get_manifest(apk)
        assert first["ok"] is True
        assert second["cached"] is True
        engine._execute.assert_called_once()

    def test_timeout_is_reported_not_raised(self, tmp_path, monkeypatch):
        apk = _make_apk(tmp_path / "app.apk", {"classes.dex": b"dex"})
        engine = AscEngine(cache=False)
        with mock.patch(
            "checks.static.engine.subprocess.run",
            side_effect=__import__("subprocess").TimeoutExpired("droidasc", 1),
        ):
            result = engine.get_manifest(apk)
        assert result["ok"] is False
        assert "timeout" in result["stderr"]


class TestProfileBuilding:
    """Construção do perfil com ASC e com fallback."""

    def test_builtin_engine_is_refused(self, tmp_path, monkeypatch):
        monkeypatch.setenv("RASPILOT_STATIC_CACHE", "0")
        apk = _make_apk(
            tmp_path / "app.apk",
            {"classes.dex": b"frida magisk XposedBridge"},
        )
        profile = build_static_profile(
            None, "com.example.app", apk_path=apk, engine="builtin"
        )
        assert profile["available"] is False
        assert profile["engine"] == "asc"
        assert "removido" in (profile["summary"].get("error") or "")
        assert "requirements.txt" in (profile["summary"].get("error") or "")

    def test_missing_asc_is_blocking_not_fallback(self, tmp_path, monkeypatch):
        monkeypatch.setenv("RASPILOT_STATIC_CACHE", "0")
        monkeypatch.setattr(
            "checks.static.profile.asc_available", lambda: False
        )
        apk = _make_apk(
            tmp_path / "app.apk",
            {"classes.dex": b"frida CertificatePinner VpnService"},
        )
        profile = build_static_profile(
            None, "com.example.app", apk_path=apk, engine="asc"
        )
        assert profile["available"] is False
        assert profile["vectors"] == {}
        assert "droidasc" in (profile["summary"].get("error") or "")
        assert "requirements.txt" in (profile["summary"].get("error") or "")

    def test_asc_profile_uses_manifest_classes_and_refs(self, tmp_path, monkeypatch):
        monkeypatch.setenv("RASPILOT_STATIC_CACHE", "0")
        apk = _make_apk(tmp_path / "app.apk", {"classes.dex": b"dex"})

        class FakeAsc:
            version = "0.1.2.post3"

            def __init__(self, *args, **kwargs):
                pass

            def get_manifest(self, path, timeout=None):
                return {
                    "ok": True,
                    "stdout": (
                        '<manifest package="com.example.app">'
                        '<application android:debuggable="true" '
                        'android:networkSecurityConfig="@xml/nsc"/>'
                        "</manifest>"
                    ),
                    "stderr": "",
                    "rc": 0,
                    "cmd": [],
                    "cached": False,
                }

            def list_classes(self, path, prefix=None, timeout=None):
                return {
                    "ok": True,
                    "stdout": (
                        "Lde/robv/android/xposed/XposedBridge;\n"
                        "Lcom/scottyab/rootbeer/RootBeer;\n"
                    ),
                    "stderr": "",
                    "rc": 0,
                    "cmd": [],
                    "cached": False,
                }

            def parse_classes(self, result):
                return [
                    line.strip()
                    for line in (result.get("stdout") or "").splitlines()
                    if line.strip()
                ]

            def find_refs_parsed(
                self,
                path,
                kind,
                value=None,
                class_name=None,
                fuzzy_class=False,
                timeout=None,
            ):
                if kind == "string" and value and "frida" in value:
                    return {
                        "ok": True,
                        "hits": [
                            {
                                "dex": "classes.dex",
                                "class": "Lcom/example/Check;",
                                "method": "run",
                                "matched": "(frida)",
                                "raw": "x",
                            }
                        ],
                        "error": None,
                    }
                return {"ok": True, "hits": [], "error": None}

        monkeypatch.setattr("checks.static.profile.AscEngine", FakeAsc)
        monkeypatch.setattr("checks.static.profile.asc_available", lambda: True)
        profile = build_static_profile(
            None, "com.example.app", apk_path=apk, engine="asc"
        )
        assert profile["engine"] == "asc"
        assert profile["manifest"]["debuggable"] is True
        assert profile["manifest"]["network_security_config"] == "@xml/nsc"
        assert profile["classes_count"] == 2
        assert profile["vectors"]["hooking"]["present"] is True
        assert profile["vectors"]["root"]["present"] is True
        frida = profile["vectors"]["frida"]["findings"]
        assert any(item["method"] == "run" for item in frida)

    def test_generic_getpackageinfo_is_low_confidence(self, tmp_path, monkeypatch):
        """Somente getPackageInfo genérico não torna tamper efetivo."""
        monkeypatch.setenv("RASPILOT_STATIC_CACHE", "0")
        apk = _make_apk(tmp_path / "app.apk", {"classes.dex": b"dex"})
        FakeAsc = _asc_stub(hits={
            "getPackageInfo": [{
                "dex": "classes.dex",
                "class": "Lcom/example/app/Helper;",
                "method": "read",
                "matched": "(getPackageInfo)",
                "raw": "x",
            }],
        })
        monkeypatch.setattr("checks.static.profile.AscEngine", FakeAsc)
        monkeypatch.setattr("checks.static.profile.asc_available", lambda: True)
        profile = build_static_profile(
            None, "com.example.app", apk_path=apk, engine="asc"
        )
        view = vector_view(profile, "tamper")
        assert view["present"] is True
        assert view["confidence"] == "low"
        assert view["effective"] is False

    def test_signature_check_is_effective(self, tmp_path, monkeypatch):
        monkeypatch.setenv("RASPILOT_STATIC_CACHE", "0")
        apk = _make_apk(tmp_path / "app.apk", {"classes.dex": b"dex"})
        FakeAsc = _asc_stub(hits={
            "checkSignatures": [{
                "dex": "classes.dex",
                "class": "Lcom/example/app/Integrity;",
                "method": "check",
                "matched": "(checkSignatures)",
                "raw": "x",
            }],
        })
        monkeypatch.setattr("checks.static.profile.AscEngine", FakeAsc)
        monkeypatch.setattr("checks.static.profile.asc_available", lambda: True)
        profile = build_static_profile(
            None, "com.example.app", apk_path=apk, engine="asc"
        )
        view = vector_view(profile, "tamper")
        assert view["present"] is True
        assert view["effective"] is True
        assert view["confidence"] == "high"

    def test_library_owner_downgrades_confidence(self, tmp_path, monkeypatch):
        monkeypatch.setenv("RASPILOT_STATIC_CACHE", "0")
        apk = _make_apk(tmp_path / "app.apk", {"classes.dex": b"dex"})
        FakeAsc = _asc_stub(hits={
            "checkSignatures": [{
                "dex": "classes.dex",
                "class": "Landroidx/core/app/ActivityCompat;",
                "method": "check",
                "matched": "(checkSignatures)",
                "raw": "x",
            }],
        })
        monkeypatch.setattr("checks.static.profile.AscEngine", FakeAsc)
        monkeypatch.setattr("checks.static.profile.asc_available", lambda: True)
        profile = build_static_profile(
            None, "com.example.app", apk_path=apk, engine="asc"
        )
        view = vector_view(profile, "tamper")
        assert view["present"] is True
        assert view["confidence"] == "low"
        assert view["effective"] is False

    def test_asc_queries_follow_requested_vectors(self, tmp_path, monkeypatch):
        monkeypatch.setenv("RASPILOT_STATIC_CACHE", "0")
        apk = _make_apk(tmp_path / "app.apk", {"classes.dex": b"dex"})
        FakeAsc = _asc_stub()
        FakeAsc.calls = []
        monkeypatch.setattr("checks.static.profile.AscEngine", FakeAsc)
        monkeypatch.setattr("checks.static.profile.asc_available", lambda: True)
        build_static_profile(
            None, "com.example.app", apk_path=apk, engine="asc",
            vectors=["root"],
        )
        values = {value for _kind, value, _class in FakeAsc.calls}
        assert any("magisk" in str(value) for value in values)
        assert "getPackageInfo" not in values
        assert "checkSignatures" not in values
        assert "networkSecurityConfig" not in values

    def test_message_digest_is_context_not_protection(self, tmp_path, monkeypatch):
        monkeypatch.setenv("RASPILOT_STATIC_CACHE", "0")
        apk = _make_apk(tmp_path / "app.apk", {"classes.dex": b"dex"})
        FakeAsc = _asc_stub(hits={
            "java.security.MessageDigest": [{
                "dex": "classes.dex",
                "class": "Lcom/example/app/Hash;",
                "method": "check",
                "matched": "(java.security.MessageDigest)",
                "raw": "x",
            }],
        })
        monkeypatch.setattr("checks.static.profile.AscEngine", FakeAsc)
        monkeypatch.setattr("checks.static.profile.asc_available", lambda: True)
        profile = build_static_profile(
            None, "com.example.app", apk_path=apk, engine="asc"
        )
        view = vector_view(profile, "tamper")
        assert view["present"] is True
        assert view["confidence"] == "low"

    def test_network_security_config_alone_is_not_pinning(
        self, tmp_path, monkeypatch
    ):
        monkeypatch.setenv("RASPILOT_STATIC_CACHE", "0")
        apk = _make_apk(tmp_path / "app.apk", {"classes.dex": b"dex"})
        FakeAsc = _asc_stub(hits={
            "networkSecurityConfig": [{
                "dex": "classes.dex",
                "class": "Lcom/example/app/Net;",
                "method": "config",
                "matched": "(networkSecurityConfig)",
                "raw": "x",
            }],
        })
        monkeypatch.setattr("checks.static.profile.AscEngine", FakeAsc)
        monkeypatch.setattr("checks.static.profile.asc_available", lambda: True)
        profile = build_static_profile(
            None, "com.example.app", apk_path=apk, engine="asc"
        )
        view = vector_view(profile, "pinning")
        assert view["present"] is True
        assert view["confidence"] == "low"
        assert view["effective"] is False

    def test_corrupt_apk_is_error_not_no_tampering(self, tmp_path, monkeypatch):
        monkeypatch.setenv("RASPILOT_STATIC_CACHE", "0")
        apk = tmp_path / "broken.apk"
        apk.write_bytes(b"not a zip")
        FakeAsc = _asc_stub()
        monkeypatch.setattr(FakeAsc, "get_manifest", lambda *a, **k: {
            "ok": False, "stdout": "", "stderr": "bad zip", "rc": 1,
            "cmd": [], "cached": False,
        })
        monkeypatch.setattr("checks.static.profile.AscEngine", FakeAsc)
        monkeypatch.setattr("checks.static.profile.asc_available", lambda: True)
        profile = build_static_profile(
            None, "com.example.app", apk_path=str(apk), engine="asc"
        )
        # O ASC falha ao abrir o APK; não há fallback silencioso.
        assert profile["available"] is False

    def test_profile_memo_has_a_size_limit(self):
        saved = static_profile_module._PROFILE_MEMO.copy()
        try:
            static_profile_module._PROFILE_MEMO.clear()
            for index in range(static_profile_module._PROFILE_MEMO_LIMIT + 5):
                static_profile_module._memo_put((index,), {"index": index})
            assert (
                len(static_profile_module._PROFILE_MEMO)
                == static_profile_module._PROFILE_MEMO_LIMIT
            )
            assert static_profile_module._memo_get((0,)) is None
        finally:
            static_profile_module._PROFILE_MEMO.clear()
            static_profile_module._PROFILE_MEMO.update(saved)

    def test_unavailable_without_apk(self, monkeypatch):
        monkeypatch.setenv("RASPILOT_STATIC_CACHE", "0")
        monkeypatch.setattr("checks.static.profile.asc_available", lambda: True)
        dm = mock.MagicMock()
        dm.run_shell.return_value = {"ok": True, "rc": 0, "stdout": "", "stderr": ""}
        profile = build_static_profile(dm, "com.example.app", engine="asc")
        assert profile["available"] is False
        assert "APK" in (profile["summary"].get("error") or "")


class TestHelpers:
    """Funções de merge usadas pelos checks."""

    def test_vector_view_none_when_unavailable(self):
        assert vector_view(None, "frida") is None
        assert vector_view({"available": False}, "frida") is None
        assert vector_view(_profile("frida"), "root") is None

    def test_merge_signature_detection(self):
        merged = merge_signature_detection(
            {"static_detected": False, "evidence": [], "types": []},
            vector_view(_profile("hooking"), "hooking"),
        )
        assert merged["static_detected"] is True
        assert merged["asc_available"] is True
        assert merged["evidence"]

    def test_merge_pinning_detection_overrides_error(self):
        merged = merge_pinning_detection(
            {"pinning_detected": False, "type": "none", "error": "sem APK"},
            vector_view(_profile("pinning"), "pinning"),
        )
        assert merged["pinning_detected"] is True
        assert "error" not in merged
        assert merged["type"] in (
            "okhttp", "trustkit", "network_security_config", "native", "asc"
        )

    def test_weak_pinning_evidence_is_not_pinning(self):
        """Flutter/Conscrypt sem indicador forte não viram pinning."""
        merged = merge_pinning_detection(
            {"pinning_detected": False, "type": "none", "evidence": []},
            vector_view(
                _profile("pinning", confidence="low"), "pinning"
            ),
        )
        assert merged["pinning_detected"] is False
        assert merged["asc_weak_only"] is True

    def test_app_owned_targets_none_when_unavailable(self):
        assert app_owned_targets(None) == []

    def test_app_owned_targets_extrai_classe_e_metodo_do_app(self):
        findings = [
            {
                "vector": "hooking", "source": "asc", "kind": "method_ref",
                "value": "getStackTrace", "evidence": "x", "confidence": "low",
                "class": "Lcom/example/app/Foo;", "method": "checkHook",
                "label": "inspeção de stack trace", "owner": "app",
            },
        ]
        view = vector_view(_profile("hooking", findings=findings), "hooking")
        targets = app_owned_targets(view)
        assert targets == [("Lcom/example/app/Foo;", "checkHook")]

    def test_app_owned_targets_ignora_biblioteca_e_sdk_terceiro(self):
        findings = [
            {
                "vector": "hooking", "source": "asc", "kind": "method_ref",
                "value": "getStackTrace", "evidence": "x", "confidence": "high",
                "class": "Lokhttp3/internal/connection/RealCall;",
                "method": "callStart", "label": "lib", "owner": "library",
            },
            {
                "vector": "hooking", "source": "asc", "kind": "method_ref",
                "value": "getStackTrace", "evidence": "x", "confidence": "high",
                "class": "Lorg/koin/core/instance/InstanceFactory;",
                "method": "create", "label": "sdk", "owner": "third_party_sdk",
            },
        ]
        view = vector_view(_profile("hooking", findings=findings), "hooking")
        assert app_owned_targets(view) == []

    def test_app_owned_targets_inclui_unknown_ofuscado_com_confianca_baixa(self):
        """Classe ofuscada (owner=unknown) com confiança baixa ainda conta.

        A atribuição de owner já filtra biblioteca/SDK conhecido; exigir
        confiança alta aqui descartaria justamente os achados em código
        ofuscado do próprio app, que é o caso mais comum em apps reais.
        """
        findings = [
            {
                "vector": "hooking", "source": "asc", "kind": "method_ref",
                "value": "getStackTrace", "evidence": "x", "confidence": "low",
                "class": "Lab3Xy9/q8Hjk2;", "method": "a", "label": "stack",
                "owner": "unknown",
            },
        ]
        view = vector_view(_profile("hooking", findings=findings), "hooking")
        assert app_owned_targets(view) == [("Lab3Xy9/q8Hjk2;", "a")]

    def test_app_owned_targets_ignora_achados_sem_metodo(self):
        findings = [
            {
                "vector": "hooking", "source": "apk_bytes", "kind": "signature",
                "value": "xposed", "evidence": "x", "confidence": "high",
                "class": "", "method": "", "label": "xposed", "owner": "apk",
            },
        ]
        view = vector_view(_profile("hooking", findings=findings), "hooking")
        assert app_owned_targets(view) == []

    def test_app_owned_targets_dedup_e_limite(self):
        findings = [
            {
                "vector": "hooking", "source": "asc", "kind": "method_ref",
                "value": "v", "evidence": "x", "confidence": "low",
                "class": "Lcom/app/Foo;", "method": "check",
                "label": "x", "owner": "app",
            }
        ] * 3
        view = vector_view(_profile("hooking", findings=findings), "hooking")
        targets = app_owned_targets(view, limit=1)
        assert targets == [("Lcom/app/Foo;", "check")]


class TestAntiFridaStaticVerdict:
    """O perfil estático separa 'sem proteção' de 'bypass venceu'."""

    @staticmethod
    def _run(profile):
        dm = mock.MagicMock()
        check = AntiFridaCheck(dm)
        detection = {
            "vulnerable": True,
            "detected": False,
            "observation_status": "observed",
            "detection_methods_found": [],
            "strong_signals": [],
            "weak_signals": [],
            "app_alive_at_end": True,
            "session_unsafe": False,
        }
        with mock.patch.object(
            check, "check_frida_processes", return_value={"detected": True}
        ), mock.patch.object(
            check, "check_frida_ports", return_value={"detected": False}
        ), mock.patch.object(
            check, "check_frida_threads", return_value={"detected": False}
        ), mock.patch.object(
            check, "check_frida_libraries", return_value={"detected": False}
        ):
            return check.run_all(
                None,  # type: ignore[arg-type]
                pid=1,
                app_detection=detection,
                static_profile=profile,
            )

    def test_no_protection_becomes_na(self):
        result = self._run(_profile("frida", present=False))
        assert result["vulnerable"] is None
        assert result["status_hint"] == "N/A"
        assert result["protection_detected"] is False
        assert result["bypass_skipped_reason"]
        status, summary = Reporter._status_for("anti_frida", result)
        assert status == "N/A"
        assert summary["static_present"] is False

    def test_static_protection_keeps_vulnerable_true(self):
        result = self._run(_profile("frida", present=True))
        assert result["vulnerable"] is True
        assert result["status_hint"] is None
        assert result["protection_detected"] is True
        status, _summary = Reporter._status_for("anti_frida", result)
        assert status == "FALHOU"

    def test_medium_confidence_reference_is_not_protection(self):
        """Uma referência genérica a Frida não vira 'proteção detectada'."""
        result = self._run(_profile("frida", present=True, confidence="medium"))
        assert result["vulnerable"] is None
        assert result["status_hint"] == "N/A"
        assert result["protection_detected"] is False

    def test_without_profile_keeps_legacy_verdict(self):
        result = self._run(None)
        assert result["vulnerable"] is True
        assert result["status_hint"] is None


class TestCheckStaticIntegration:
    """Os checks reaproveitam o perfil sem alterar falsamente o veredito."""

    def test_anti_hooking_uses_profile(self):
        dm = mock.MagicMock()
        dm.run_shell.return_value = {"ok": True, "rc": 0, "stdout": "", "stderr": ""}
        dm.run_shell_root.return_value = dm.run_shell.return_value
        check = AntiHookingCheck(dm, mode="detect")
        detection = {
            "detected": False,
            "detection_methods_found": [],
            "strong_signals": [],
            "weak_signals": [],
            "app_alive_at_end": True,
            "session_unsafe": False,
        }
        result = check.run_all(
            "com.example.app",
            precomputed_detection=detection,
            static_profile=_profile("hooking"),
        )
        assert result["static_detection"]["static_detected"] is True
        assert result["protection_detected"] is True
        assert result["static_analysis"]["engine"] == "asc"
        assert result["bypass_successful"] is None

    def test_anti_root_keeps_device_verdict_and_adds_app_detection(self):
        dm = mock.MagicMock()
        dm.run_shell.return_value = {"ok": True, "rc": 0, "stdout": "", "stderr": ""}
        dm.run_shell_root.return_value = dm.run_shell.return_value
        result = AntiRootCheck(dm).run_all(static_profile=_profile("root"))
        assert result["is_rooted"] is False
        assert result["app_root_detection"]["present"] is True
        assert result["static_analysis"]["vector"] == "root"

    def test_ssl_uses_profile_when_builtin_scan_misses(self):
        dm = mock.MagicMock()
        check = SSLPinningCheck(dm, mode="detect")
        with mock.patch.object(
            check,
            "detect_pinning",
            return_value={"pinning_detected": False, "type": "none", "evidence": []},
        ):
            result = check.run_all(
                "com.example.app", static_profile=_profile("pinning")
            )
        assert result["pinning_detected"] is True
        assert result["bypass_successful"] is None
        assert result["static_analysis"]["present"] is True

    def test_ssl_weak_native_evidence_is_skipped(self):
        """Evidência fraca + lacuna nativa não pode virar N/A."""
        profile = _profile("pinning", confidence="low")
        profile["coverage"]["pinning"]["possible_gaps"] = [
            "possível checagem nativa/fora da camada Java (indício: boringssl)"
        ]
        check = SSLPinningCheck(mock.MagicMock(), mode="detect")
        result = check.run_all("com.example.app", static_profile=profile)
        assert result["pinning_suspected"] is True
        assert result["status_hint"] == "SKIP"
        status, summary = Reporter._status_for("ssl_pinning", result)
        assert status == "SKIP"
        assert summary["pinning_suspected"] is True

    def test_ssl_weak_evidence_runs_probe(self):
        """Com evidência fraca, o bypass vira probe de tráfego TLS."""
        profile = _profile("pinning", confidence="low")
        profile["coverage"]["pinning"]["possible_gaps"] = [
            "possível checagem nativa/fora da camada Java (indício: boringssl)"
        ]
        check = SSLPinningCheck(mock.MagicMock(), mode="bypass")
        probe = {
            "success": True,
            "intercepted_hosts": ["api.example"],
            "evidence_strength": "host",
            "app_alive_at_end": True,
        }
        with mock.patch.object(check, "attempt_bypass", return_value=probe) as attempt:
            result = check.run_all("com.example.app", static_profile=profile)
        attempt.assert_called_once()
        assert attempt.call_args.kwargs["window"] >= 20
        assert attempt.call_args.kwargs.get("interact") is True
        assert result["tls_observed"] is True
        assert result["intercepted_hosts"] == ["api.example"]
        assert result["pinning_detected"] is False
        assert result["status_hint"] == "SKIP"
        status, summary = Reporter._status_for("ssl_pinning", result)
        assert status == "SKIP"
        assert summary["tls_observed"] is True


def test_ssl_native_tls_activity_counts_as_observed():
    """X509/verify nativo prova atividade TLS mesmo sem host Java."""
    profile = _profile("pinning", confidence="low")
    profile["coverage"]["pinning"]["possible_gaps"] = [
        "possível checagem nativa/fora da camada Java (indício: boringssl)"
    ]
    check = SSLPinningCheck(mock.MagicMock(), mode="bypass")
    probe = {
        "success": False,
        "intercepted_hosts": [],
        "bypass_logs": ["libssl.so: X509_verify_cert -> X509_V_OK"],
        "app_alive_at_end": True,
    }
    with mock.patch.object(check, "attempt_bypass", return_value=probe):
        result = check.run_all("com.example.app", static_profile=profile)
    assert result["tls_observed"] is True
    assert result["status_hint"] == "SKIP"
