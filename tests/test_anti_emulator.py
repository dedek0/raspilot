"""Testes do AntiEmulatorCheck — detecção e bypass de proteção anti-emulador.

O check tem duas partes distintas:

- o **contexto do dispositivo** (a máquina da auditoria é emulada?) —
  preservado do check anterior e agora apenas informativo;
- a **proteção do app** (o app detecta emulador? o bypass vence?) —
  a parte nova, verificada por análise estática do APK e por observação
  dinâmica (probe/bypass).
"""

from __future__ import annotations

import zipfile
from unittest import mock

from checks.anti_emulator import AntiEmulatorCheck


def _make_apk(path, blobs: dict) -> str:
    """Cria um APK fake com as entradas indicadas.

    Args:
        path: Caminho do arquivo a criar.
        blobs: Mapa ``nome da entrada -> bytes``.

    Returns:
        Caminho do APK criado.
    """
    with zipfile.ZipFile(path, "w") as zf:
        for name, data in blobs.items():
            zf.writestr(name, data)
    return str(path)


class TestDeviceContext:
    """Vetores de classificação do dispositivo de auditoria."""

    def test_props_qemu(self, avd_dm):
        """AVD: propriedades QEMU detectadas."""
        res = AntiEmulatorCheck(avd_dm).check_emulator_props()
        assert res["detected"] is True
        assert any("qemu" in e for e in res["evidence"])

    def test_props_physical(self, clean_dm):
        """Dispositivo físico: props não indicam emulador."""
        res = AntiEmulatorCheck(clean_dm).check_emulator_props()
        assert res["detected"] is False

    def test_google_manufacturer_is_not_emulator_alone(self, fake_dm_factory):
        """Regressão: manufacturer=Google sozinho não marca emulador
        (Pixels físicos também reportam esse valor)."""
        dm = fake_dm_factory({
            "ro.kernel.qemu": "", "ro.boot.qemu": "",
            "ro.hardware": "qcom",
            "ro.product.model": "Pixel 7",
            "ro.product.manufacturer": "Google",
            "ro.build.fingerprint": "google/panther/panther:14/UP1A:user/release-keys",
            "ro.product.device": "panther",
        })
        res = AntiEmulatorCheck(dm).check_emulator_props()
        assert res["detected"] is False

    def test_files_qemu(self, avd_dm):
        """/dev/qemu_pipe detectado."""
        res = AntiEmulatorCheck(avd_dm).check_emulator_files()
        assert res["detected"] is True
        assert "/dev/qemu_pipe" in res["evidence"]

    def test_files_ordinary_paths_not_emulator(self, fake_dm_factory):
        """Arquivos comuns não viram artefato de emulador."""
        dm = fake_dm_factory({
            "ls /dev/qemu_pipe 2>/dev/null": "/dev/random",
            "/sys/class/input": "gpio-keys\nvolume-up\n",
        })
        res = AntiEmulatorCheck(dm).check_emulator_files()
        assert res["detected"] is False

    def test_input_device_name_marks_emulator(self, fake_dm_factory):
        """Nome de input goldfish/ranchu denuncia emulador."""
        dm = fake_dm_factory({
            "/sys/class/input": "goldfish-keyboard\n",
        })
        res = AntiEmulatorCheck(dm).check_emulator_files()
        assert res["detected"] is True
        assert any("goldfish" in item for item in res["evidence"])

    def test_props_egl_and_characteristics(self, fake_dm_factory):
        """ro.hardware.egl=emulation e characteristics=emulator são decisivos."""
        dm = fake_dm_factory({
            "ro.hardware.egl": "emulation",
            "ro.hardware": "qcom",
            "ro.build.characteristics": "emulator,phone",
            "ro.kernel.qemu": "",
            "ro.boot.qemu": "",
        })
        res = AntiEmulatorCheck(dm).check_emulator_props()
        assert res["detected"] is True
        assert any("ro.hardware.egl" in item for item in res["evidence"])
        assert any("ro.build.characteristics" in item for item in res["evidence"])

    def test_props_physical_egl_characteristics_not_emulator(self, fake_dm_factory):
        """EGL/characteristics de aparelho físico não são evidência."""
        dm = fake_dm_factory({
            "ro.hardware.egl": "swiftshader",
            "ro.hardware": "qcom",
            "ro.build.characteristics": "phone",
            "ro.kernel.qemu": "",
            "ro.boot.qemu": "",
        })
        res = AntiEmulatorCheck(dm).check_emulator_props()
        assert res["detected"] is False

    def test_cpuinfo_goldfish_is_emulator(self, fake_dm_factory):
        """/proc/cpuinfo com hardware goldfish/ranchu é decisivo."""
        dm = fake_dm_factory({
            "cat /proc/cpuinfo 2>/dev/null": (
                "processor : 0\nHardware : goldfish_arm64\n"
            ),
        }, abi="arm64-v8a")
        res = AntiEmulatorCheck(dm).check_cpu_architecture()
        assert res["detected"] is True
        assert "goldfish" in res["cpuinfo_markers"]

    def test_cpuinfo_physical_is_not_emulator(self, fake_dm_factory):
        """cpuinfo de hardware real não é evidência de emulador."""
        dm = fake_dm_factory({
            "cat /proc/cpuinfo 2>/dev/null": (
                "processor : 0\nHardware : Qualcomm Technologies\n"
            ),
        }, abi="arm64-v8a")
        res = AntiEmulatorCheck(dm).check_cpu_architecture()
        assert res["detected"] is False

    def test_abi_cross_check_mismatch_is_emulator(self, fake_dm_factory):
        """Build.CPU_ABI fora da abilist denuncia inconsistência de spoof."""
        dm = fake_dm_factory({
            "ro.product.cpu.abilist": "arm64-v8a,armeabi-v7a",
            "ro.product.cpu.abi": "x86_64",
        }, abi="arm64-v8a")
        res = AntiEmulatorCheck(dm).check_cpu_architecture()
        assert res["detected"] is True
        assert res["abi_mismatch"] is True

    def test_abi_cross_check_consistent_is_not_emulator(self, fake_dm_factory):
        """ABI primária igual ao primeiro item da abilist é consistente."""
        dm = fake_dm_factory({
            "ro.product.cpu.abilist": "arm64-v8a,armeabi-v7a",
            "ro.product.cpu.abi": "arm64-v8a",
        }, abi="arm64-v8a")
        res = AntiEmulatorCheck(dm).check_cpu_architecture()
        assert res["detected"] is False
        assert res["abi_mismatch"] is False

    def test_cpu_x86_is_emulator_hint(self, avd_dm):
        """x86_64 sem Chromebook é indício de emulador."""
        res = AntiEmulatorCheck(avd_dm).check_cpu_architecture()
        assert res["detected"] is True
        assert res["is_x86"] is True

    def test_cpu_arm_physical(self, clean_dm):
        """arm64 não é indício de emulador."""
        res = AntiEmulatorCheck(clean_dm).check_cpu_architecture()
        assert res["detected"] is False

    def test_cpu_x86_chromebook_descartado(self, fake_dm_factory):
        """Chromebook x86 é descartado como emulador."""
        dm = fake_dm_factory(
            {"ro.boot.hardware": "chromebook"}, abi="x86_64"
        )
        res = AntiEmulatorCheck(dm).check_cpu_architecture()
        assert res["detected"] is False

    def test_sensors_few_is_emulator(self, avd_dm):
        """Menos de 3 sensores é indício de emulador."""
        res = AntiEmulatorCheck(avd_dm).check_sensors()
        assert res["detected"] is True
        assert res["sensor_count"] == 1

    def test_sensors_many_physical(self, clean_dm):
        """4+ sensores é plausível para hardware real."""
        res = AntiEmulatorCheck(clean_dm).check_sensors()
        assert res["detected"] is False
        assert res["sensor_count"] == 4

    def test_sensors_modern_format_is_parsed(self):
        """Regressão: o formato do Android 10+ é interpretado.

        O parser antigo só reconhecia o formato "- Nome" e deixava o
        vetor permanentemente indisponível em Android moderno — um
        vetor indisponível não é evidência de nada.
        """
        output = (
            "Captured at: 21:19:04.717\n"
            "Sensor Device:\n"
            "Total 17 h/w sensors, 17 running 0 disabled clients:\n"
            "0x00000033) active-count = 1; sampling_period(ms) = {20.0}\n"
            "Sensor List:\n"
            "0x00000001) accelerometer_stk8321 | Sprd Group Ltd. | ver: 1 | "
            "type: android.sensor.accelerometer(1) | perm: n/a\n"
            "0x00000002) gyroscope_stk8321 | Sprd Group Ltd. | ver: 1 | "
            "type: android.sensor.gyroscope(4) | perm: n/a\n"
            "0x00000003) magnetometer_ak09918 | Sprd Group Ltd. | ver: 1 | "
            "type: android.sensor.magnetic_field(2) | perm: n/a\n"
            "0x00000004) light_tmd2712 | Sprd Group Ltd. | ver: 1 | "
            "type: android.sensor.light(5) | perm: n/a\n"
        )
        names = AntiEmulatorCheck._parse_sensors(output)
        assert len(names) == 4
        assert names[0] == "accelerometer_stk8321"

    def test_sensors_virtual_name_is_emulator(self):
        """Sensor com nome de emulador é indício de ambiente virtual."""
        output = (
            "Sensor List:\n"
            "0x00000001) goldfish_accel | AOSP | ver: 1 | "
            "type: android.sensor.accelerometer(1) | perm: n/a\n"
        )
        names = AntiEmulatorCheck._parse_sensors(output)
        assert AntiEmulatorCheck._is_virtual_sensor(names[0]) is True

    def test_sensors_unavailable_is_not_evidence(self, fake_dm_factory):
        """dumpsys indisponível não vira evidência nem erro fatal."""
        dm = fake_dm_factory({
            "dumpsys sensorservice": {"ok": False, "rc": 1, "stdout": "", "stderr": "erro"},
        })
        res = AntiEmulatorCheck(dm).check_sensors()
        assert res["detected"] is False
        assert res["error"]

    def test_bluetooth_placeholder(self, fake_dm_factory):
        """MAC 02:00:00:00:00:00 é placeholder de emulador."""
        dm = fake_dm_factory(
            {"settings get secure bluetooth_address": "02:00:00:00:00:00"}
        )
        res = AntiEmulatorCheck(dm).check_bluetooth_mac()
        assert res["detected"] is True

    def test_bluetooth_real(self, clean_dm):
        """MAC real não é indício."""
        res = AntiEmulatorCheck(clean_dm).check_bluetooth_mac()
        assert res["detected"] is False

    def test_genymotion_detected(self, fake_dm_factory):
        """Package Genymotion detectado."""
        dm = fake_dm_factory(
            {"pm list packages": "package:com.genymotion.superuser"}
        )
        res = AntiEmulatorCheck(dm).check_genymotion()
        assert res["detected"] is True

    def test_third_party_ldplayer(self, fake_dm_factory):
        """LDPlayer detectado via package."""
        dm = fake_dm_factory(
            {"pm list packages": "package:com.android.flysilkworm", "ps -A": ""}
        )
        res = AntiEmulatorCheck(dm).check_third_party_emulators()
        assert res["detected"] is True
        assert "ldplayer" in res["types"]

    def test_third_party_bluestacks(self, fake_dm_factory):
        """BlueStacks detectado via package."""
        dm = fake_dm_factory(
            {"pm list packages": "package:com.bluestacks.settings", "ps -A": ""}
        )
        res = AntiEmulatorCheck(dm).check_third_party_emulators()
        assert "bluestacks" in res["types"]

    def test_third_party_nox(self, fake_dm_factory):
        """Nox detectado via processo."""
        dm = fake_dm_factory({"pm list packages": "", "ps -A": "root 1 0 noxd"})
        res = AntiEmulatorCheck(dm).check_third_party_emulators()
        assert "nox" in res["types"]

    def test_knox_is_not_nox_false_positive(self, fake_dm_factory):
        """Regressão: substrings 'knox' NÃO devem casar como emulador Nox."""
        dm = fake_dm_factory({
            "pm list packages": (
                "package:com.vendor.knox.securefolder\n"
                "package:com.vendor.knox.attestation\n"
                "package:com.android.chrome"
            ),
            "ps -A": "u0 100 500 0 0 0 S com.vendor.knox.securefolder",
        })
        res = AntiEmulatorCheck(dm).check_third_party_emulators()
        assert res["detected"] is False
        assert res["types"] == []

    def test_third_party_waydroid(self, fake_dm_factory):
        """Waydroid detectado via package."""
        dm = fake_dm_factory(
            {"pm list packages": "package:org.lineageos.waydroid", "ps -A": ""}
        )
        res = AntiEmulatorCheck(dm).check_third_party_emulators()
        assert "waydroid" in res["types"]


class TestDeviceClassification:
    """Consolidação do contexto do dispositivo."""

    def test_avd(self, avd_dm):
        """AVD: is_emulator=True, type=qemu_avd, confidence=high."""
        res = AntiEmulatorCheck(avd_dm).classify_device()
        assert res["is_emulator"] is True
        assert res["emulator_type"] == "qemu_avd"
        assert res["confidence"] == "high"

    def test_genymotion(self, fake_dm_factory):
        """Genymotion: type=genymotion, confidence=high."""
        dm = fake_dm_factory({
            "pm list packages": "package:com.genymotion.superuser",
            "ls /system/bin/genymotion": "/system/bin/genymotion",
        })
        res = AntiEmulatorCheck(dm).classify_device()
        assert res["is_emulator"] is True
        assert res["emulator_type"] == "genymotion"

    def test_physical_device(self, clean_dm):
        """Físico: is_emulator=False, type=None, confidence=high."""
        res = AntiEmulatorCheck(clean_dm).classify_device()
        assert res["is_emulator"] is False
        assert res["emulator_type"] is None
        assert res["confidence"] == "high"

    def test_all_seven_vectors_present(self, clean_dm):
        """Os 7 vetores estão presentes no resultado consolidado."""
        res = AntiEmulatorCheck(clean_dm).classify_device()
        assert set(res["checks"]) == {
            "emulator_props", "emulator_files", "cpu_architecture",
            "sensors", "bluetooth_mac", "genymotion", "third_party_emulators",
        }

    def test_reproducible(self, avd_dm):
        """classify_device é reprodutível (idempotente)."""
        a = AntiEmulatorCheck(avd_dm).classify_device()
        b = AntiEmulatorCheck(avd_dm).classify_device()
        assert a == b


def _emu_profile(present: bool = True, confidence: str = "high") -> dict:
    return {
        "available": True,
        "engine": "asc",
        "version": "0.1.2.post3",
        "package": "com.example.app",
        "vectors": {
            "emulator": {
                "present": present,
                "confidence": confidence if present else "none",
                "findings": [{
                    "vector": "emulator", "source": "asc", "kind": "class_ref",
                    "value": "DexGuardEmulatorDetected",
                    "evidence": "classe DexGuardEmulatorDetected",
                    "confidence": confidence,
                    "label": "DexGuard: detecção de emulador",
                }] if present else [],
                "total": 1 if present else 0,
                "sources": ["asc"],
                "owners": {"app": 1} if present else {},
                "app_evidence": present,
            }
        },
        "coverage": {"emulator": {"possible_gaps": []}},
    }


class TestStaticDetection:
    """Detecção estática de assinaturas anti-emulador (ASC obrigatório)."""

    def test_raw_scan_removed_without_profile(self, clean_dm, tmp_path):
        apk = _make_apk(
            tmp_path / "sdk.apk",
            {"classes.dex": b"xxDexGuardEmulatorDetectedyy"},
        )
        res = AntiEmulatorCheck(clean_dm).detect_static(
            "com.example.app", apk_path=apk
        )
        assert res["static_detected"] is False
        assert res["available"] is False
        assert "ASC" in res["details"]

    def test_profile_with_sdk_detection_is_effective(self):
        check = AntiEmulatorCheck(object())
        from checks.static import vector_view
        view = vector_view(_emu_profile(), "emulator")
        assert view["present"] is True
        assert view["effective"] is True


class TestEvidenceHelpers:
    """Classificação de evidência (morte e linhas de logcat)."""

    def test_agent_crash_is_instrumentation_death(self, clean_dm):
        """A morte com o agente no logcat é da ferramenta, não do app."""
        logcat = {
            "available": True,
            "agent_terminated": True,
            "categories": {"frida_agent_crash": 12},
            "death": {"detected": True, "kind": "crash", "signal": "SIGSEGV"},
        }
        res = AntiEmulatorCheck(clean_dm)._classify_death(
            logcat, {"available": True, "alive_at_end": True}, False
        )
        assert res == "instrumentation_crash"

    def test_baseline_death_is_not_a_protection_signal(self, clean_dm):
        """App que morre sozinho no baseline não prova nada."""
        logcat = {"available": True, "categories": {}}
        res = AntiEmulatorCheck(clean_dm)._classify_death(
            logcat, {"available": True, "alive_at_end": False}, False
        )
        assert res == "baseline_death"

    def test_alive_process_has_no_death_classification(self, clean_dm):
        """Processo vivo: nenhuma classificação de morte."""
        logcat = {"available": True, "categories": {}}
        res = AntiEmulatorCheck(clean_dm)._classify_death(logcat, None, True)
        assert res is None

    def test_generic_crash_without_emulator_evidence_is_unclassified(
        self, clean_dm
    ):
        """Crash genérico não vira reação anti-emulador só por haver baseline."""
        logcat = {
            "available": True,
            "categories": {},
            "high_categories": {},
            "death": {
                "detected": True,
                "kind": "crash",
                "signal": "SIGABRT",
            },
            "security_signals": [],
        }
        res = AntiEmulatorCheck(clean_dm)._classify_death(
            logcat, {"available": True, "alive_at_end": True}, False
        )
        assert res == "unclassified_death"

    def test_threat_lines_from_target(self, clean_dm):
        """Linha do app que acusa detecção de emulador é evidência."""
        logcat = {
            "target_lines": [
                "10-20 21:34:41.460 9507 9525 F com.example.app: emulator detected",
                "10-20 21:34:41.460 9507 9525 F com.example.app: usando token",
            ],
            "vendor_signals": [],
        }
        res = AntiEmulatorCheck._emulator_threat_lines(logcat)
        assert len(res) == 1
        assert "emulator detected" in res[0]

    def test_generic_emulator_log_is_not_threat(self, clean_dm):
        """Linha genérica sem afirmação de detecção não é evidência."""
        logcat = {
            "target_lines": [
                "10-20 21:34:41.460 9507 9525 I com.example.app: cache do emulator pronto",
            ],
            "vendor_signals": [],
        }
        res = AntiEmulatorCheck._emulator_threat_lines(logcat)
        assert res == []


class TestRunAll:
    """Consolidação do veredito de proteção e bypass."""

    def test_no_protection_is_failure(self, clean_dm, tmp_path):
        """App sem proteção anti-emulador: protection_detected=False."""
        apk = _make_apk(tmp_path / "clean.apk", {"classes.dex": b"nada"})
        res = AntiEmulatorCheck(clean_dm).run_all(
            "com.example.app",
            apk_path=apk,
            precomputed_detection={"detected": False, "error": None},
        )
        assert res["protection_detected"] is False
        assert res["bypass_successful"] is None
        assert res["bypass_skipped_reason"]
        assert res["device_is_emulator"] is False

    def test_protection_resisted_bypass(self, clean_dm, tmp_path):
        """Proteção existe e resiste: bypass_successful=False."""
        apk = _make_apk(
            tmp_path / "sdk.apk", {"classes.dex": b"DexGuardEmulatorDetected"}
        )
        res = AntiEmulatorCheck(clean_dm).run_all(
            "com.example.app",
            static_profile=_emu_profile(),
            precomputed_detection={"detected": False, "error": None},
            precomputed_bypass={"success": False, "blocked": True, "error": None},
        )
        assert res["protection_detected"] is True
        assert res["bypass_successful"] is False

    def test_bypass_won(self, clean_dm, tmp_path):
        """Proteção existe, mas o bypass venceu."""
        apk = _make_apk(
            tmp_path / "sdk.apk", {"classes.dex": b"DexGuardEmulatorDetected"}
        )
        res = AntiEmulatorCheck(clean_dm).run_all(
            "com.example.app",
            static_profile=_emu_profile(),
            precomputed_detection={"detected": True, "error": None},
            precomputed_bypass={"success": True, "blocked": False, "error": None},
        )
        assert res["protection_detected"] is True
        assert res["bypass_successful"] is True

    def test_detect_mode_skips_bypass(self, clean_dm, tmp_path):
        """No modo detect o bypass não roda e o motivo é registrado."""
        apk = _make_apk(
            tmp_path / "sdk.apk", {"classes.dex": b"DexGuardEmulatorDetected"}
        )
        res = AntiEmulatorCheck(clean_dm, mode="detect").run_all(
            "com.example.app",
            static_profile=_emu_profile(),
            precomputed_detection={"detected": True, "error": None},
        )
        assert res["protection_detected"] is True
        assert res["bypass_successful"] is None
        assert "detect" in res["bypass_skipped_reason"]

    def test_no_java_skips_bypass(self, clean_dm, tmp_path):
        """Com --no-java o bypass é pulado (hooks Java são essenciais)."""
        apk = _make_apk(
            tmp_path / "sdk.apk", {"classes.dex": b"DexGuardEmulatorDetected"}
        )
        res = AntiEmulatorCheck(clean_dm, no_java=True).run_all(
            "com.example.app",
            static_profile=_emu_profile(),
            precomputed_detection={"detected": True, "error": None},
        )
        assert res["bypass_successful"] is None
        assert "no-java" in res["bypass_skipped_reason"]

    def test_detection_error_without_static_is_error(self, clean_dm, tmp_path):
        """Sem sinal estático e sem observação, o check é inconclusivo."""
        apk = _make_apk(tmp_path / "clean.apk", {"classes.dex": b"nada"})
        res = AntiEmulatorCheck(clean_dm).run_all(
            "com.example.app",
            apk_path=apk,
            precomputed_detection={"detected": False, "error": "spawn falhou"},
        )
        assert res["protection_detected"] is False
        assert "spawn falhou" in res["error"]

    def test_device_context_is_kept(self, clean_dm, tmp_path):
        """O contexto do dispositivo continua no resultado."""
        apk = _make_apk(tmp_path / "clean.apk", {"classes.dex": b"nada"})
        res = AntiEmulatorCheck(clean_dm).run_all(
            "com.example.app",
            apk_path=apk,
            precomputed_detection={"detected": False, "error": None},
        )
        assert res["device_environment"]["is_emulator"] is False
        assert res["device_is_emulator"] is False


class TestDynamicEvidence:
    """Consulta decisiva é indício; só reação explícita detecta."""

    def _check(self, alive=True, lines=None, payload=None):
        dm = mock.MagicMock()
        dm.is_app_alive.return_value = alive
        dm.logcat_since.return_value = list(lines or [])
        dm.baseline = None
        check = AntiEmulatorCheck(dm, mode="bypass")
        check._device_context_cache = {
            "is_emulator": False,
            "evaluated_vectors": ["emulator_props"],
        }

        def fake_load(session, path, on_message=None, **kwargs):
            if on_message and payload:
                on_message({"type": "send", "payload": payload}, None)
            return mock.MagicMock()

        patches = [
            mock.patch("checks.anti_emulator.load_script_file", side_effect=fake_load),
            mock.patch("checks.anti_emulator.load_stealth", return_value=[]),
            mock.patch("checks.anti_emulator.OBSERVATION_POLL_INTERVAL", 0.0),
        ]
        for patch in patches:
            patch.start()
        try:
            result = check.check_emulator_detection_in_app(
                mock.MagicMock(), window=1, pid=123,
                package_name="com.example.app", logcat_mark=0,
            )
        finally:
            for patch in patches:
                patch.stop()
        return result

    def test_decisive_query_only_is_indicated_not_detected(self):
        result = self._check(payload={
            "type": "emulator-detection",
            "channel": "decisive",
            "method": "SystemProperties.get",
            "detail": "ro.kernel.qemu",
            "kind": "query",
        })
        assert result["indicated"] is True
        assert result["detected"] is False
        assert result["query_only"] is True
        assert result["reaction_observed"] is False

    def test_unknown_liveness_is_inconclusive(self):
        result = self._check(alive=None)
        assert result["app_alive_at_end"] is None
        assert result["detected"] is False
        assert result["observation_status"] == "inconclusive"

    def test_unclassified_death_is_inconclusive(self):
        result = self._check(alive=False, lines=[])
        assert result["detected"] is False
        assert result["death_classification"] == "unclassified_death"
        assert result["observation_status"] == "inconclusive"

    def test_tls_logcat_does_not_sustain_emulator(self):
        line = (
            "10-29 13:00:00.000 123 456 E com.example.app: "
            "SSLHandshakeException: pinning failed"
        )
        result = self._check(lines=[line])
        assert result["detected"] is False

    def test_emulator_logcat_is_reaction(self):
        line = (
            "10-29 13:00:00.000 123 456 E com.example.app: emulator detected"
        )
        result = self._check(lines=[line])
        assert result["detected"] is True
        assert result["strong_signals"]


class TestMaskAdaptation:
    """Máscara é adaptativa e não injeta perfil de emulador em físico."""

    def test_physical_device_flag_is_false(self, clean_dm):
        check = AntiEmulatorCheck(clean_dm)
        replacements = check._script_replacements("mask")
        assert replacements["__RASPILOT_EMU_DEVICE_IS_EMULATOR__"] == "false"
        assert check._device_context()["is_emulator"] is False

    def test_avd_flag_is_true(self, avd_dm):
        check = AntiEmulatorCheck(avd_dm)
        replacements = check._script_replacements("mask")
        assert replacements["__RASPILOT_EMU_DEVICE_IS_EMULATOR__"] == "true"

    def test_physical_replacements_keep_real_identity(self, clean_dm):
        """Físico: ABI real, build type user e serial/bootloader vazios."""
        replacements = AntiEmulatorCheck(clean_dm)._script_replacements("mask")
        assert replacements["__RASPILOT_EMU_DEVICE_IS_EMULATOR__"] == "false"
        assert replacements["__RASPILOT_EMU_ABI__"] == '"arm64-v8a"'
        assert replacements["__RASPILOT_EMU_BUILD_TYPE__"] == '"user"'
        assert replacements["__RASPILOT_EMU_SERIAL__"] == '""'
        assert replacements["__RASPILOT_EMU_BOOTLOADER__"] == '""'
        for forbidden in ('"x86_64"', '"userdebug"', '"unknown"'):
            assert replacements["__RASPILOT_EMU_ABI__"] != forbidden
            assert replacements["__RASPILOT_EMU_BUILD_TYPE__"] != forbidden
            assert replacements["__RASPILOT_EMU_SERIAL__"] != forbidden
            assert replacements["__RASPILOT_EMU_BOOTLOADER__"] != forbidden

    def test_avd_replacements_apply_emulator_profile(self, avd_dm):
        """AVD: ABI/build/serial de emulador entram no perfil de máscara."""
        replacements = AntiEmulatorCheck(avd_dm)._script_replacements("mask")
        assert replacements["__RASPILOT_EMU_DEVICE_IS_EMULATOR__"] == "true"
        assert replacements["__RASPILOT_EMU_ABI__"] == '"x86_64"'
        assert replacements["__RASPILOT_EMU_BUILD_TYPE__"] == '"userdebug"'
        assert replacements["__RASPILOT_EMU_SERIAL__"] == '"unknown"'
        assert replacements["__RASPILOT_EMU_BOOTLOADER__"] == '"unknown"'

    def test_physical_rendered_mask_does_not_inject_identity(self, clean_dm):
        """Físico: o render não injeta x86_64/userdebug/unknown."""
        from checks.anti_emulator import SPOOF_SCRIPT
        from script_loader import render_script

        replacements = AntiEmulatorCheck(clean_dm)._script_replacements("mask")
        with open(SPOOF_SCRIPT, encoding="utf-8") as fh:
            source = fh.read()
        rendered = render_script(source, replacements)
        assert "ADAPTIVE_MASK" in rendered
        assert "mask adaptativo: dispositivo físico" in rendered
        assert "'ro.product.cpu.abi': \"x86_64\"" not in rendered
        assert "'ro.build.type': \"userdebug\"" not in rendered
        assert "'ro.serialno': \"unknown\"" not in rendered
        assert "TYPE: \"userdebug\"" not in rendered
        assert "SERIAL: \"unknown\"" not in rendered
        assert "'ro.product.cpu.abi': \"arm64-v8a\"" in rendered
        assert 'CPU_ABI: "arm64-v8a"' in rendered

    def test_physical_build_model_fingerprint_guard(self, clean_dm):
        """Físico: MODEL/FINGERPRINT só seriam trocados após o guard."""
        from checks.anti_emulator import SPOOF_SCRIPT
        from script_loader import render_script

        replacements = AntiEmulatorCheck(clean_dm)._script_replacements("mask")
        with open(SPOOF_SCRIPT, encoding="utf-8") as fh:
            source = fh.read()
        rendered = render_script(source, replacements)
        assert "MODEL: 'sdk_gphone64_x86_64'" in rendered
        assert "'ro.build.fingerprint': EMU.FINGERPRINT" in rendered
        build_start = rendered.index("function hookBuildFields()")
        guard = rendered.index(
            "mask adaptativo: Build real preservado", build_start
        )
        apply = rendered.index("Object.keys(EMU).forEach", build_start)
        assert build_start < guard < apply
        # O guard de main também impede qualquer hook de spoof no físico.
        main_guard = rendered.index(
            "mask adaptativo: dispositivo físico — nenhum spoof aplicado"
        )
        native_call = rendered.index("hookNative();", main_guard)
        assert main_guard < native_call

    def test_avd_rendered_mask_has_consistent_cpu_abi(self, avd_dm):
        """AVD: Build.CPU_ABI e ro.product.cpu.abi usam a mesma ABI."""
        from checks.anti_emulator import SPOOF_SCRIPT
        from script_loader import render_script

        replacements = AntiEmulatorCheck(avd_dm)._script_replacements("mask")
        with open(SPOOF_SCRIPT, encoding="utf-8") as fh:
            source = fh.read()
        rendered = render_script(source, replacements)
        assert "'ro.product.cpu.abi': \"x86_64\"" in rendered
        assert "CPU_ABI: \"x86_64\"" in rendered
        assert "CPU_ABI2: ''" in rendered
        assert "TYPE: \"userdebug\"" in rendered
        assert "SERIAL: \"unknown\"" in rendered

    def test_script_preserves_physical_values(self, clean_dm):
        from checks.anti_emulator import SPOOF_SCRIPT
        from script_loader import render_script

        check = AntiEmulatorCheck(clean_dm)
        replacements = check._script_replacements("mask")
        assert replacements["__RASPILOT_EMU_ABI__"] != '"x86_64"'
        assert replacements["__RASPILOT_EMU_BUILD_TYPE__"] == '"user"'
        with open(SPOOF_SCRIPT, encoding="utf-8") as fh:
            source = fh.read()
        rendered = render_script(source, replacements)
        assert "ADAPTIVE_MASK" in rendered
        assert "PHYSICAL_PROPS" in rendered
        assert "__RASPILOT_EMU_DEVICE_IS_EMULATOR__" not in rendered
        assert "'ro.product.cpu.abi': 'x86_64'" not in rendered
        assert "TYPE: 'userdebug'" not in rendered

    def test_native_and_java_file_coverage_present(self):
        from checks.anti_emulator import SPOOF_SCRIPT

        with open(SPOOF_SCRIPT, encoding="utf-8") as fh:
            source = fh.read()
        for token in (
            "'stat'", "'lstat'", "'__statx'", "'open'", "'openat'",
            "'open64'", "'fopen'", "'opendir'",
            "isFile", "isDirectory", "listFiles",
            "Os.access", "Os.stat",
        ):
            assert token in source, token

    def test_fdopen_and_java_open_coverage_present(self):
        """Cobertura nativa/Java de fdopen/stat/open/openat."""
        from checks.anti_emulator import SPOOF_SCRIPT

        with open(SPOOF_SCRIPT, encoding="utf-8") as fh:
            source = fh.read()
        for token in (
            "emulatorFds", "hookNativeFdopen", "native.fdopen",
            "trackEmulatorFd", "forgetFd",
            "Os.lstat", "Os.open", "Build.CPU_ABI",
        ):
            assert token in source, token

    def test_generic_crash_stays_unclassified(self, clean_dm):
        """Crash genérico continua inconclusivo, sem reação anti-emulador."""
        logcat = {
            "available": True,
            "categories": {},
            "death": {"detected": True, "kind": "crash", "signal": "SIGSEGV"},
        }
        res = AntiEmulatorCheck(clean_dm)._classify_death(
            logcat, {"available": True, "alive_at_end": True}, False
        )
        assert res == "unclassified_death"


class _EmuModule:
    """Módulo fake: devolve uma lista de eventos pré-definida."""

    def __init__(self, evidence, alive=True):
        self.evidence = evidence
        self.alive = alive

    def detect(self):
        return {"available": True, "name": "fake"}

    def run_phase(self, config, window=12, interact=False, **kwargs):
        return {"ok": True, "run": {
            "pid": 123, "app_alive_at_end": self.alive,
            "evidence": self.evidence, "lines": [], "module_ready": True,
        }, "error": None}

    def scoped_modules_for(self, package_name):
        return []


class TestModuleEvidence:
    """Só neutralize real conta como máscara."""

    def test_observe_decisive_is_not_masked(self):
        evidence = [{
            "kind": "observe", "channel": "emulator:decisive",
            "method": "SystemProperties.get", "detail": "ro.kernel.qemu",
        }]
        check = AntiEmulatorCheck(object(), method="module", xposed=_EmuModule(evidence))
        result = check.attempt_module_bypass("com.example.app", window=1)
        assert result["masked_channels"] == []
        assert result["success"] is None

    def test_neutralize_decisive_is_masked(self):
        evidence = [{
            "kind": "neutralize", "channel": "emulator:decisive",
            "method": "SystemProperties.get", "detail": "ro.kernel.qemu",
        }]
        check = AntiEmulatorCheck(object(), method="module", xposed=_EmuModule(evidence))
        result = check.attempt_module_bypass("com.example.app", window=1)
        assert result["masked_channels"]
        assert result["success"] is True


class TestScriptReplacements:
    """A porta stealth do frida-server chega ao proc_filter.js."""

    def test_frida_port_is_rendered_decimal_and_hex(self):
        from unittest import mock

        from checks.stealth import PROC_FILTER_SCRIPT
        from script_loader import render_script

        dm = mock.MagicMock()
        dm.frida_port = 12345
        dm.last_spawn_package = "com.example.app"
        check = AntiEmulatorCheck(dm)
        with open(PROC_FILTER_SCRIPT, encoding="utf-8") as fh:
            source = fh.read()
        rendered = render_script(source, check._script_replacements("probe"))
        assert "12345" in rendered
        assert "3039" in rendered
        assert "__RASPILOT_FRIDA_PORT" not in rendered
