"""RASPilot — construção do perfil estático do APK.

O perfil responde a três perguntas por vetor de proteção:

1. o APK contém artefatos/classes/strings associados ao vetor?
2. em quais classes/métodos esses artefatos aparecem? (ASC/uplink)
3. os hooks do bypass atual cobrem as técnicas encontradas?

Ele **não** responde se a checagem foi executada. A execução continua
sendo medida pela camada dinâmica; o perfil serve para evitar vereditos
como "bypass venceu" quando o app não tem proteção nenhuma ou quando a
técnica usada está fora do alcance dos hooks.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import tempfile
import zipfile
from collections import OrderedDict
from datetime import datetime, timezone
from typing import Dict, Iterable, List, Optional, Tuple

import paths
from checks.apk_utils import pull_apk, scan_apk
from checks.static.engine import AscEngine, asc_available
from checks.taxonomy import is_app_evidence, marker_owner, owner_counts
from checks.static.queries import (
    ASC_QUERIES,
    BYPASS_HOOKS,
    FRIDA_SIGNATURES,
    NATIVE_HINTS,
    PROFILE_VERSION,
    ROOT_SIGNATURES,
    TAMPER_SIGNATURES,
    VECTOR_LABELS,
    VECTORS,
)
from rasp_vendors import VENDORS

logger = logging.getLogger("raspilot.static.profile")

_CONFIDENCE_ORDER = {"none": 0, "low": 1, "medium": 2, "high": 3}

# Confiança alta só é útil quando o achado tem contexto do próprio vetor.
# getPackageInfo(pkg, 0), networkSecurityConfig isolado ou um TrustManager
# genérico não provam checagem de assinatura/pinning.
_CONTEXT_TOKENS: Dict[str, Tuple[str, ...]] = {
    "tamper": (
        "get_signatures", "get_signing_certificates", "checksignatures",
        "signinginfo", "packageinfo;->signatures", "packageinfo.signatures",
        "signing certificates", "messagedigest", "crc32", "checksum",
        "integrity", "integritytoken", "safetynet", "play integrity",
        "tamper", "digest",
    ),
    "pinning": (
        "pin", "trustkit", "pinningtrustmanager", "networksecuritytrustmanager",
        "roottrustmanager", "networksecurityconfig", "certificate",
        "x509trustmanager", "flutter", "conscrypt", "boringssl",
    ),
}

# Owners que não representam código do app/RASP não sustentam confiança
# média/alta sozinhos: a biblioteca pode estar empacotada sem ser usada.
_LOW_CONFIDENCE_OWNERS = ("library", "third_party_sdk", "framework", "unknown")

# Marcadores de frameworks/SDKs que não estão no catálogo de vendors.
_KNOWN_MARKERS: Tuple[Tuple[str, str, str], ...] = (
    ("hooking", "XposedBridge", "Xposed"),
    ("hooking", "de.robv.android.xposed", "Xposed"),
    ("hooking", "LSPosed", "LSPosed"),
    ("hooking", "LSPlant", "LSPlant"),
    ("hooking", "Substrate", "Cydia Substrate"),
    ("hooking", "SandHook", "SandHook"),
    ("hooking", "YAHFA", "YAHFA"),
    ("hooking", "libdobby", "Dobby"),
    ("hooking", "shadowhook", "ShadowHook"),
    ("hooking", "libbytehook", "ByteHook"),
    ("root", "RootBeer", "RootBeer"),
    ("root", "SafetyNet", "SafetyNet"),
    ("root", "Play Integrity", "Play Integrity"),
    ("pinning", "CertificatePinner", "OkHttp CertificatePinner"),
    ("pinning", "TrustKit", "TrustKit"),
    ("tamper", "IntegrityToken", "Play Integrity"),
    ("tamper", "SafetyNet", "SafetyNet"),
    ("pinning", "PinningTrustManager", "PinningTrustManager"),
    ("emulator", "DexGuardEmulatorDetected", "DexGuard"),
    ("emulator", "isRunningOnEmulator", "detecção de emulador"),
    ("emulator", "goldfish", "goldfish"),
    ("emulator", "ranchu", "ranchu"),
    ("frida", "frida", "Frida"),
    ("proxy", "ProxyDetector", "detector de proxy"),
    ("proxy", "ProxyCheck", "checagem de proxy"),
    ("proxy", "AntiProxy", "anti-proxy"),
    ("proxy", "VpnDetector", "detector de VPN"),
    ("proxy", "VpnCheck", "checagem de VPN"),
    ("proxy", "VpnService", "referência a VpnService"),
)

_PROFILE_MEMO: "OrderedDict[tuple, dict]" = OrderedDict()
# Sessões MCP vivem por horas e podem analisar dezenas de APKs; o cache em
# memória precisa de teto para não crescer sem limite.
_PROFILE_MEMO_LIMIT = 32


def _memo_get(key: tuple) -> Optional[dict]:
    """Lê do cache LRU em memória, movendo a chave para o fim."""
    value = _PROFILE_MEMO.get(key)
    if value is None:
        return None
    _PROFILE_MEMO.move_to_end(key)
    return value


def _memo_put(key: tuple, value: dict) -> None:
    """Grava no cache LRU em memória respeitando o teto configurado."""
    _PROFILE_MEMO[key] = value
    _PROFILE_MEMO.move_to_end(key)
    while len(_PROFILE_MEMO) > _PROFILE_MEMO_LIMIT:
        _PROFILE_MEMO.popitem(last=False)


def _apk_digest_and_singles(apks: List[str]) -> Tuple[str, Dict[str, str]]:
    """Calcula o digest combinado e os digests por APK em uma só leitura.

    O algoritmo é idêntico ao de :func:`checks.static.engine.apk_digest`
    (nome do arquivo + conteúdo, em ordem), mas cada byte é lido uma única
    vez para alimentar o hash combinado e o hash individual. O hash
    individual semeia o cache interno do ``AscEngine``, evitando que o
    mesmo APK seja lido de novo pelo adaptador.
    """
    combined = hashlib.sha256()
    singles: Dict[str, str] = {}
    for path in sorted(apks):
        single = hashlib.sha256()
        name = os.path.basename(path).encode("utf-8", errors="replace")
        single.update(name)
        single.update(b"\0")
        combined.update(name)
        combined.update(b"\0")
        with open(path, "rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                single.update(chunk)
                combined.update(chunk)
        singles[path] = single.hexdigest()
    return combined.hexdigest(), singles


def _now_iso() -> str:
    """Timestamp UTC em ISO-8601."""
    return datetime.now(timezone.utc).isoformat()


def _confidence_max(values: Iterable[str]) -> str:
    """Retorna a maior confiança de uma coleção."""
    best = "none"
    for value in values:
        if _CONFIDENCE_ORDER.get(value, 0) > _CONFIDENCE_ORDER.get(best, 0):
            best = value
    return best


def _finding(
    vector: str,
    source: str,
    kind: str,
    value: str,
    evidence: str,
    confidence: str = "medium",
    class_name: str = "",
    method: str = "",
    label: str = "",
    owner: str = "unknown",
) -> dict:
    """Monta um achado estático normalizado."""
    return {
        "vector": vector,
        "source": source,
        "kind": kind,
        "value": value,
        "evidence": evidence,
        "confidence": confidence,
        "class": class_name,
        "method": method,
        "label": label or value,
        "owner": owner,
    }


def _dedupe(findings: List[dict]) -> List[dict]:
    """Remove achados duplicados preservando a ordem e a maior confiança."""
    seen: Dict[tuple, int] = {}
    out: List[dict] = []
    for item in findings:
        key = (
            item.get("vector"),
            item.get("source"),
            item.get("kind"),
            item.get("value"),
            item.get("class"),
            item.get("method"),
        )
        if key in seen:
            index = seen[key]
            if _CONFIDENCE_ORDER.get(item.get("confidence"), 0) > _CONFIDENCE_ORDER.get(
                out[index].get("confidence"), 0
            ):
                out[index] = item
            continue
        seen[key] = len(out)
        out.append(item)
    return out


def _builtin_signatures(
    requested: Optional[Iterable[str]] = None,
) -> List[tuple]:
    """Combina as assinaturas de bytes de todos os checks em uma lista.

    A varredura é feita uma única vez por APK; cada assinatura leva o
    nome do vetor a que pertence. Quando ``requested`` é informado,
    apenas os vetores pedidos entram na varredura.

    Args:
        requested: Vetores solicitados; ``None`` significa todos.

    Returns:
        Lista ``(vetor, [(needle, descrição), ...])``.
    """
    wanted = set(requested) if requested is not None else set(VECTORS)
    signatures: List[tuple] = []
    if "frida" in wanted:
        signatures.append(("frida", FRIDA_SIGNATURES))
    if "root" in wanted:
        signatures.append(("root", ROOT_SIGNATURES))
    if "tamper" in wanted:
        signatures.append(("tamper", TAMPER_SIGNATURES))
    try:
        from checks.anti_hooking import STATIC_SIGNATURES as hook_signatures
        from checks.anti_emulator import STATIC_SIGNATURES as emulator_signatures
        from checks.anti_proxy import STATIC_SIGNATURES as proxy_signatures
        from checks.ssl_pinning import STATIC_SIGNATURES as ssl_signatures
    except Exception:  # pragma: no cover - proteção contra import circular
        logger.debug("Não foi possível importar todas as assinaturas", exc_info=True)
        return signatures

    for signature_type, needles in hook_signatures:
        # O grupo "frida" do anti-hooking descreve um artefato de
        # instrumentação, não uma checagem anti-hook. Ele é coberto pelo
        # vetor frida; misturar os dois contamina o veredito.
        if signature_type == "frida" or "hooking" not in wanted:
            continue
        signatures.append(
            (
                "hooking",
                [
                    (needle, f"{signature_type}: {description}")
                    for needle, description in needles
                ],
            )
        )
    if "emulator" in wanted:
        for signature_type, needles in emulator_signatures:
            signatures.append(
                (
                    "emulator",
                    [
                        (needle, f"{signature_type}: {description}")
                        for needle, description in needles
                    ],
                )
            )
    if "pinning" in wanted:
        for signature_type, needles in ssl_signatures:
            signatures.append(
                (
                    "pinning",
                    [
                        (needle, f"{signature_type}: {description}")
                        for needle, description in needles
                    ],
                )
            )
    if "proxy" in wanted:
        for signature_type, needles in proxy_signatures:
            signatures.append(
                (
                    "proxy",
                    [
                        (needle, f"{signature_type}: {description}")
                        for needle, description in needles
                    ],
                )
            )
    # O bloco <pin-set> é o sinal forte de pinning no network security
    # config; o atributo networkSecurityConfig sozinho só indica que o
    # app usa a configuração (pode não ter pin).
    if "pinning" in wanted:
        signatures.append(
            (
                "pinning",
                [
                    (b"pin-set", "elemento <pin-set> em network security config"),
                    (b"certificate-pinning", "certificate-pinning em configuração de rede"),
                ],
            )
        )
    return signatures


def _builtin_confidence(vector: str, description: str) -> str:
    """Atribui confiança a uma assinatura de bytes.

    A mesma string pode significar coisas diferentes: `Flutter` prova que
    o app usa Flutter, não que ele faz pinning; `Runtime.exec` é usado por
    qualquer app. A confiança alta fica reservada a artefatos específicos
    do vetor.
    """
    text = (description or "").lower()
    if vector == "frida":
        if any(token in text for token in ("re.frida.server", "gum-js-loop", "libfrida", "linjector", "frida-gadget")):
            return "high"
        return "low"
    if vector == "hooking":
        if any(token in text for token in ("xposed", "lsposed", "lsplant", "sandhook", "yahfa", "dobby", "bytehook", "shadowhook", "substrate", "edxposed")):
            return "high"
        if "frida" in text:
            return "low"
        return "low"
    if vector == "root":
        if any(token in text for token in ("rootbeer", "magisk", "superuser", "system/xbin/su", "system/bin/su", "test-keys", "isdevicerooted", "isrooted", "safetynet", "play integrity", "busybox")):
            return "high"
        return "low"
    if vector == "emulator":
        if any(token in text for token in ("dexguard", "emulatordetected", "isrunningonemulator", "emulatorfound", "ro.kernel.qemu", "goldfish", "ranchu", "sdk_gphone", "vbox86", "qemu_pipe")):
            return "high"
        return "low"
    if vector == "tamper":
        if any(token in text for token in (
            "get_signatures", "get_signing_certificates", "checksignatures",
            "signinginfo", "packageinfo;->signatures", "packageinfo.signatures",
            "signing certificates", "play integrity", "safetynet",
            "integritytoken",
        )):
            return "high"
        if any(token in text for token in (
            "messagedigest", "getpackagecodepath", "getpackageresourcepath",
            "crc32", "checksum", "digest",
        )):
            return "medium"
        return "low"
    if vector == "pinning":
        if any(token in text for token in (
            "trustkit", "pinningtrustmanager", "ssl_ctx_set_custom_verify",
            "publickeypinner", "pin-set", "certificate-pinning",
        )):
            return "high"
        # NetworkSecurityTrustManager/RootTrustManager são classes do
        # próprio Android NSC: provam que o app usa a configuração, não
        # que existe um pin. Flutter/Conscrypt/okhttp idem.
        if any(token in text for token in (
            "networksecuritytrustmanager", "roottrustmanager",
        )):
            return "low"
        return "low"
    if vector == "proxy":
        if any(token in text for token in (
            "http.proxyhost", "https.proxyhost", "socksproxyhost",
            "gethttpproxy", "getdefaultproxy", "proxyinfo",
            "transport_vpn", "vpnservice", "http_proxy", "https_proxy",
            "proxydetector", "vpndetector", "proxycheck", "vpncheck",
            "antiproxy",
        )):
            return "high"
        if any(token in text for token in (
            "proxyselector", "networkinterface", "getnetworkinterfaces",
            "connectivitymanager", "getlinkproperties",
        )):
            return "medium"
        return "low"
    return "medium"


def _scan_builtin(
    apks: List[str],
    errors: Optional[List[str]] = None,
    requested: Optional[Iterable[str]] = None,
) -> List[dict]:
    """Varre os APKs por assinaturas de bytes (sempre disponível)."""
    signatures = _builtin_signatures(requested)
    findings: List[dict] = []
    for apk in apks:
        try:
            found = scan_apk(apk, signatures)
        except (zipfile.BadZipFile, OSError) as exc:
            logger.warning("APK inválido para varredura estática: %s", exc)
            if errors is not None:
                errors.append(f"scan_apk {os.path.basename(apk)}: {exc}")
            continue
        for vector, descriptions in found.items():
            for description in descriptions:
                findings.append(
                    _finding(
                        vector=vector,
                        source="apk_bytes",
                        kind="signature",
                        value=description,
                        evidence=f"[APK] {description}",
                        confidence=_builtin_confidence(vector, description),
                        label=description,
                        owner="apk",
                    )
                )
    return findings


def _parse_manifest(xml_text: str) -> dict:
    """Extrai dados de segurança do manifesto decodificado."""
    manifest: dict = {
        "available": bool(xml_text),
        "package": None,
        "debuggable": False,
        "allow_backup": None,
        "uses_cleartext_traffic": None,
        "extract_native_libs": None,
        "network_security_config": None,
        "meta_data": [],
        "permissions": [],
    }
    if not xml_text:
        return manifest

    match = re.search(r'<manifest[^>]*\bpackage="([^"]+)"', xml_text)
    if match:
        manifest["package"] = match.group(1)

    def _attr(name: str) -> Optional[str]:
        match = re.search(r'android:%s="([^"]+)"' % re.escape(name), xml_text)
        return match.group(1) if match else None

    manifest["debuggable"] = (_attr("debuggable") or "").lower() == "true"
    manifest["allow_backup"] = _attr("allowBackup")
    manifest["uses_cleartext_traffic"] = _attr("usesCleartextTraffic")
    manifest["extract_native_libs"] = _attr("extractNativeLibs")
    manifest["network_security_config"] = _attr("networkSecurityConfig")
    manifest["meta_data"] = re.findall(
        r'<meta-data[^>]*android:name="([^"]+)"', xml_text
    )[:50]
    manifest["permissions"] = re.findall(
        r'<uses-permission[^>]*android:name="([^"]+)"', xml_text
    )[:80]
    return manifest


def _classes_from_apks(engine: AscEngine, apks: List[str], errors: List[str]) -> List[str]:
    """Lista classes de todos os APKs, deduplicando descritores."""
    classes: List[str] = []
    seen = set()
    for apk in apks:
        result = engine.list_classes(apk)
        if not result.get("ok"):
            errors.append(f"listclass {os.path.basename(apk)}: {result.get('stderr')}")
            continue
        for name in engine.parse_classes(result):
            if name not in seen:
                seen.add(name)
                classes.append(name)
    return classes


def _matches_frida_class(lowered: str) -> bool:
    """Evita marcar o pacote de um app cujo nome contém "frida".

    ``com.exemplo.fridaplayer`` não é uma classe de detecção; ``FridaDetector``
    e ``AntiFrida`` são. O teste olha segmentos da classe, não substring.
    """
    if re.search(r"(^|[.$])(anti)?frida([.$]|$)", lowered):
        return True
    return bool(
        re.search(
            r"(^|[.$])(anti)?frida(detect|detection|check|scan|hook|trace|guard|shield)",
            lowered,
        )
    )


def _owner_confidence(confidence: str, owner: str) -> str:
    """Rebaixa confiança de achados atribuídos a biblioteca/SDK/desconhecido."""
    if owner in _LOW_CONFIDENCE_OWNERS and confidence in ("medium", "high"):
        return "low"
    return confidence


def _class_findings(classes: List[str], package_name: str = "") -> List[dict]:
    """Transforma classes conhecidas em achados por vetor."""
    findings: List[dict] = []
    for name in classes:
        normalized = name.replace("/", ".").strip("L;")
        lowered = normalized.lower()
        for vector, marker, label in _KNOWN_MARKERS:
            if marker.lower() == "frida" and not _matches_frida_class(lowered):
                continue
            if marker.lower() in lowered:
                owner = marker_owner(name, package_name)
                confidence = "low" if marker.lower() == "frida" else "medium"
                confidence = _owner_confidence(confidence, owner)
                if vector == "pinning" and owner in ("library", "third_party_sdk"):
                    label = f"{label} (classe de biblioteca)"
                findings.append(
                    _finding(
                        vector=vector,
                        source="asc",
                        kind="class",
                        value=name,
                        evidence=f"classe {normalized} contém '{marker}'",
                        confidence=confidence,
                        class_name=name,
                        label=label,
                        owner=owner,
                    )
                )
    return findings


def _rasp_sdks(classes: List[str]) -> List[dict]:
    """Mapeia classes encontradas para o catálogo de SDKs de RASP."""
    results: Dict[str, dict] = {}
    for vendor in VENDORS:
        for token in vendor.tokens:
            if "." not in token:
                continue
            needle = token.lower()
            matches = [
                name
                for name in classes
                if needle in name.replace("/", ".").strip("L;").lower()
            ]
            if not matches:
                continue
            entry = results.setdefault(
                vendor.name,
                {"name": vendor.name, "tokens": [], "classes": []},
            )
            if token not in entry["tokens"]:
                entry["tokens"].append(token)
            for name in matches[:5]:
                if name not in entry["classes"]:
                    entry["classes"].append(name)
    return sorted(results.values(), key=lambda item: item["name"])


def _has_dex(apk: str) -> bool:
    """Informa se o APK contém pelo menos um ``classes*.dex``."""
    try:
        with zipfile.ZipFile(apk) as archive:
            return any(name.endswith(".dex") for name in archive.namelist())
    except (OSError, zipfile.BadZipFile):
        return False


def _has_manifest(apk: str) -> bool:
    """Informa se o APK contém ``AndroidManifest.xml``."""
    try:
        with zipfile.ZipFile(apk) as archive:
            return "AndroidManifest.xml" in archive.namelist()
    except (OSError, zipfile.BadZipFile):
        return False


def _asc_profile(
    engine: AscEngine,
    apks: List[str],
    errors: List[str],
    package_name: str = "",
    vectors: Optional[Iterable[str]] = None,
) -> dict:
    """Executa as consultas de alto sinal no ASC."""
    requested = set(vectors) if vectors is not None else set(VECTORS)
    dex_apks = [apk for apk in apks if _has_dex(apk)] or apks
    manifest_apk = next((apk for apk in apks if _has_manifest(apk)), apks[0])
    findings: List[dict] = []
    manifest: dict = {"available": False}
    classes: List[str] = []

    eng_manifest = engine.get_manifest(manifest_apk)
    if eng_manifest.get("ok"):
        manifest = _parse_manifest(eng_manifest.get("stdout") or "")
    else:
        errors.append(f"getmanifest: {eng_manifest.get('stderr')}")

    classes = _classes_from_apks(engine, dex_apks, errors)
    findings.extend(
        item for item in _class_findings(classes, package_name)
        if item.get("vector") in requested
    )

    for query in ASC_QUERIES:
        if query["vector"] not in requested:
            continue
        for apk in dex_apks:
            result = engine.find_refs_parsed(
                apk,
                query["kind"],
                value=query.get("value"),
                class_name=query.get("class_name"),
                fuzzy_class=bool(query.get("fuzzy_class")),
            )
            if not result.get("ok"):
                errors.append(
                    "findrefs %s %s (%s): %s"
                    % (
                        query["kind"],
                        query.get("value") or query.get("class_name"),
                        os.path.basename(apk),
                        result.get("error"),
                    )
                )
                continue
            for hit in result.get("hits") or []:
                member = hit.get("method") or hit.get("class")
                hit_class = hit.get("class") or ""
                if query["vector"] == "pinning" and query["kind"] == "type":
                    # Referências dentro da própria biblioteca (okhttp,
                    # TrustKit) não provam que o app use pinning; o que
                    # importa é uma referência a partir de código do app.
                    if hit_class.startswith(
                        ("Lokhttp3/", "Lcom/datatheorem/android/trustkit/")
                    ):
                        continue
                owner = marker_owner(hit_class, package_name)
                confidence = query.get("confidence") or (
                    "high" if hit.get("method") else "medium"
                )
                label = query.get("label") or ""
                context = " ".join(
                    [
                        hit.get("matched") or "",
                        hit.get("method") or "",
                        hit_class,
                        label,
                    ]
                ).lower()
                if query["vector"] == "tamper":
                    if query.get("value") == "getPackageInfo":
                        # getPackageInfo só é assinatura quando o contexto
                        # cita flags/signingInfo; a chamada genérica fica
                        # em confiança baixa.
                        if any(token in context for token in (
                            "get_signatures", "get_signing_certificates",
                            "signinginfo", "signature", "signing",
                        )):
                            confidence = "medium"
                        else:
                            confidence = "low"
                            label = (
                                "leitura genérica de PackageInfo "
                                "(não é assinatura)"
                            )
                if query["vector"] == "frida":
                    context = " ".join(
                        [
                            hit.get("matched") or "",
                            hit.get("method") or "",
                            hit_class,
                        ]
                    ).lower()
                    usage_tokens = (
                        "frida-server",
                        "frida-inject",
                        "download",
                        "install",
                        "launch",
                        "start ",
                        "stop ",
                        "activate",
                        "deactivate",
                        "ui/",
                        "screen",
                        "about",
                    )
                    detection_tokens = (
                        "detection",
                        "detected",
                        "anti-frida",
                        "tamper",
                        "security",
                        "protect",
                        "found",
                        "threat",
                        "hook",
                        "trace",
                        "debug",
                        "monitor",
                    )
                    if any(token in context for token in usage_tokens):
                        confidence = "low"
                        label = "referência de uso do Frida (não é detecção)"
                    elif any(token in context for token in detection_tokens):
                        confidence = "high"
                        label = "detecção de Frida"
                    else:
                        confidence = "medium"
                        label = "referência a Frida (pode ser detecção)"
                if query["vector"] == "pinning" and query["kind"] == "impl":
                    cls = hit_class.lower()
                    if any(
                        token in cls
                        for token in (
                            "trustall",
                            "allowall",
                            "noop",
                            "insecure",
                            "permissive",
                            "bypass",
                        )
                    ):
                        confidence = "low"
                        label = "TrustManager permissivo (não é pinning)"
                    elif any(
                        token in cls
                        for token in (
                            "pinning",
                            "trustkit",
                            "certificate",
                            "publickey",
                            "sslpin",
                        )
                    ):
                        confidence = "high"
                        label = "TrustManager com indício de pinning"
                    else:
                        # Implementação de X509TrustManager é comum em
                        # apps que só querem um TrustManager próprio.
                        confidence = "low"
                        label = "TrustManager customizado (não prova pinning)"
                confidence = _owner_confidence(confidence, owner)
                findings.append(
                    _finding(
                        vector=query["vector"],
                        source="asc",
                        kind="%s_ref" % query["kind"],
                        value=query.get("value") or query.get("class_name") or "",
                        evidence=(
                            f"{hit.get('class') or member} referencia "
                            f"{query.get('display') or query.get('value') or query.get('class_name')}"
                        ),
                        confidence=confidence,
                        class_name=hit_class,
                        method=hit.get("method") or "",
                        label=label,
                        owner=owner,
                    )
                )

    return {
        "manifest": manifest,
        "classes_count": len(classes),
        "classes": classes,
        "rasp_sdks": _rasp_sdks(classes),
        "findings": findings,
    }


def _has_vector_context(vector: str, findings: List[dict]) -> bool:
    """Indica se os achados têm contexto suficiente para o vetor.

    Confiança isolada não basta: uma classe chamada ``NetworkSecurityTrustManager``
    ou um ``getPackageInfo(pkg, 0)`` não provam pinning/assinatura. Para
    tamper/pinning, o texto do achado precisa citar um indicador do vetor.
    """
    tokens = _CONTEXT_TOKENS.get(vector)
    if not tokens:
        return True
    text = " ".join(
        "{} {} {}".format(
            item.get("value", ""),
            item.get("label", ""),
            item.get("evidence", ""),
        ).lower()
        for item in findings
    )
    return any(token in text for token in tokens)


def _summarize(findings: List[dict], vectors: List[str]) -> Dict[str, dict]:
    """Agrupa achados por vetor e calcula presença/confiança."""
    summary: Dict[str, dict] = {}
    for vector in vectors:
        items = [item for item in findings if item.get("vector") == vector]
        items.sort(
            key=lambda item: (
                _CONFIDENCE_ORDER.get(item.get("confidence"), 0),
                item.get("kind") != "signature",
            ),
            reverse=True,
        )
        counts = {"high": 0, "medium": 0, "low": 0}
        for item in items:
            confidence = item.get("confidence") or "low"
            if confidence in counts:
                counts[confidence] += 1
        sources = sorted({item.get("source") for item in items if item.get("source")})
        owners = owner_counts(item.get("owner") for item in items)
        app_evidence = any(
            item.get("source") == "asc"
            and item.get("confidence") in ("medium", "high")
            and is_app_evidence(item.get("owner"))
            for item in items
        )
        techniques = []
        for item in items:
            label = item.get("label") or item.get("value")
            if label and label not in techniques:
                techniques.append(label)
        confidence = _confidence_max(item.get("confidence") for item in items)
        summary[vector] = {
            "present": bool(items),
            "confidence": confidence,
            "effective": bool(
                items
                and confidence in ("medium", "high")
                and _has_vector_context(vector, items)
            ),
            "counts": counts,
            "sources": sources,
            "owners": owners,
            "app_evidence": app_evidence,
            "techniques": techniques[:12],
            "findings": items[:60],
            "total": len(items),
        }
    return summary


def _coverage(vectors: Dict[str, dict], engine: str) -> Dict[str, dict]:
    """Cruza as técnicas estáticas com os hooks do bypass."""
    coverage: Dict[str, dict] = {}
    for vector, summary in vectors.items():
        blob = " ".join(
            "{} {} {}".format(
                item.get("value", ""),
                item.get("label", ""),
                item.get("evidence", ""),
            ).lower()
            for item in summary.get("findings", [])
        )
        gaps = []
        for hint in NATIVE_HINTS.get(vector, ()):
            if hint in blob:
                gaps.append(
                    "possível checagem nativa/fora da camada Java "
                    f"(indício: {hint})"
                )
        if engine != "asc":
            gaps.append(
                "ASC indisponível: sem manifesto decodificado, classes ou xrefs"
            )
        coverage[vector] = {
            "bypass_hooks": list(BYPASS_HOOKS.get(vector, [])),
            "possible_gaps": gaps,
            "static_present": bool(summary.get("present")),
            "effective": bool(summary.get("effective")),
            "confidence": summary.get("confidence"),
            "app_evidence": bool(summary.get("app_evidence")),
        }
    return coverage


def _profile_cache_path(digest: str, engine: str, version: Optional[str], vectors: List[str]) -> str:
    """Caminho do cache em disco para um perfil."""
    root = str(paths.static_cache_dir())
    key = "-".join(
        [
            "profile",
            digest[:32],
            engine or "none",
            (version or "unknown").replace("/", "_"),
            str(PROFILE_VERSION),
            ",".join(sorted(vectors)),
        ]
    )
    return os.path.join(root, key + ".json")


def _unavailable(engine: str, reason: str, package_name: str = "") -> dict:
    """Perfil mínimo para quando a análise não pôde rodar."""
    return {
        "available": False,
        "engine": engine,
        "version": None,
        "package": package_name or None,
        "vectors": {},
        "coverage": {},
        "manifest": {"available": False},
        "rasp_sdks": [],
        "classes_count": 0,
        "summary": {
            "available": False,
            "engine": engine,
            "vectors_present": [],
            "vectors": {},
            "error": reason,
        },
        "limitations": [
            "análise estática não executada; vereditos dinâmicos não foram ajustados",
        ],
        "errors": [reason] if reason else [],
        "timestamp": _now_iso(),
        "cached": False,
    }


def build_static_profile(
    dm: object,
    package_name: str,
    apk_path: Optional[str] = None,
    engine: str = "auto",
    timeout: float = 60.0,
    cache: bool = True,
    vectors: Optional[Iterable[str]] = None,
) -> dict:
    """Constrói o perfil estático de um app.

    Args:
        dm: ``DeviceManager`` (ou fake compatível) para ``adb pull``.
        package_name: Package name do app.
        apk_path: APK local opcional (pula o pull).
        engine: ``auto`` (ASC se disponível), ``asc`` (exige ASC),
            ``builtin`` (só varredura de bytes) ou ``off``.
        timeout: Timeout por comando do ASC.
        cache: Habilita cache em memória/disco.
        vectors: Vetores a incluir; padrão todos.

    Returns:
        Perfil serializável. Nunca lança por falha do ASC: erros viram
        ``available=False`` ou entram em ``errors``.
    """
    requested = [vector for vector in (vectors or VECTORS) if vector in VECTORS]
    if not requested:
        requested = list(VECTORS)
    cache = bool(cache) and os.environ.get("RASPILOT_STATIC_CACHE", "1") != "0"

    mode = (engine or "auto").strip().lower()
    if mode == "off":
        return _unavailable("off", "análise estática desativada", package_name)

    asc_ok = asc_available()
    if mode == "asc" and not asc_ok:
        return _unavailable(
            "asc",
            "droidasc não instalado ou Python < 3.10",
            package_name,
        )
    effective_engine = "asc" if (mode in ("auto", "asc") and asc_ok) else "builtin"
    version = AscEngine().version if asc_ok else None

    with tempfile.TemporaryDirectory(prefix="raspilot_static_") as tmp:
        apks = [apk_path] if apk_path else pull_apk(dm, package_name, tmp)
        apks = [apk for apk in apks if apk and os.path.isfile(apk)]
        if not apks:
            return _unavailable(
                effective_engine,
                f"Não foi possível obter o APK de {package_name}",
                package_name,
            )

        try:
            digest, single_digests = _apk_digest_and_singles(apks)
        except OSError as exc:
            return _unavailable(
                effective_engine,
                f"APK ilegível para análise: {exc}",
                package_name,
            )
        memo_key = (digest, effective_engine, version, tuple(sorted(requested)))
        if cache:
            cached_memo = _memo_get(memo_key)
            if cached_memo is not None:
                cached = json.loads(json.dumps(cached_memo))
                cached["cached"] = True
                return cached

        cache_path = _profile_cache_path(digest, effective_engine, version, requested)
        if cache:
            try:
                with open(cache_path, "r", encoding="utf-8") as handle:
                    cached = json.load(handle)
                if isinstance(cached, dict) and cached.get("available") is not None:
                    cached["cached"] = True
                    _memo_put(memo_key, cached)
                    return cached
            except (OSError, ValueError):
                pass

        errors: List[str] = []
        findings = _scan_builtin(apks, errors, requested)
        asc_data = {
            "manifest": {"available": False},
            "classes_count": 0,
            "classes": [],
            "rasp_sdks": [],
            "findings": [],
        }
        if effective_engine == "asc":
            asc_engine = AscEngine(timeout=timeout, cache=cache)
            # Reaproveita os digests já calculados pela leitura única do
            # APK; sem isso o AscEngine relê cada arquivo para o cache.
            try:
                asc_engine._digests.update(single_digests)  # noqa: SLF001
            except (AttributeError, TypeError):
                logger.debug("AscEngine sem cache de digest reaproveitável")
            try:
                asc_data = _asc_profile(
                    asc_engine, apks, errors,
                    package_name=package_name, vectors=requested,
                )
            except Exception as exc:  # o ASC não pode derrubar o pipeline
                logger.warning("Perfil ASC falhou", exc_info=True)
                errors.append(f"ASC: {exc}")
        asc_usable = bool(
            (asc_data.get("manifest") or {}).get("available")
            or asc_data.get("classes_count")
            or asc_data.get("findings")
        )
        if effective_engine == "asc" and not asc_usable:
            effective_engine = "builtin"
            errors.append("ASC não retornou dados; usando a varredura de bytes")
        findings.extend(asc_data.get("findings") or [])
        findings = _dedupe(findings)
        if effective_engine == "builtin" and not findings and any(
            item.startswith("scan_apk ") for item in errors
        ):
            return _unavailable(
                effective_engine,
                "; ".join(errors),
                package_name,
            )

        vectors_summary = _summarize(findings, requested)
        coverage = _coverage(vectors_summary, effective_engine)
        present = [vector for vector in requested if vectors_summary[vector]["present"]]
        limitations = [
            "a análise estática vê o APK instalado; código nativo, DEX "
            "empacotado/criptografado e DEX carregado em runtime não são "
            "cobertos",
            "presença de uma checagem no APK não prova que ela foi "
            "executada na janela de observação",
        ]
        if effective_engine != "asc":
            limitations.append(
                "ASC indisponível: sem manifesto decodificado, lista de "
                "classes ou referências de método"
            )

        profile = {
            "available": True,
            "profile_version": PROFILE_VERSION,
            "engine": effective_engine,
            "version": version,
            "package": package_name,
            "apk": {
                "sha256": digest,
                "paths": [os.path.abspath(path) for path in apks],
                "names": [os.path.basename(path) for path in apks],
                "size_bytes": sum(
                    os.path.getsize(path) for path in apks
                    if os.path.isfile(path)
                ),
            },
            "vectors": vectors_summary,
            "coverage": coverage,
            "manifest": asc_data.get("manifest") or {"available": False},
            "rasp_sdks": asc_data.get("rasp_sdks") or [],
            "classes_count": asc_data.get("classes_count") or 0,
            "summary": {
                "available": True,
                "engine": effective_engine,
                "vectors_present": present,
                "vectors": {
                    vector: {
                        "present": vectors_summary[vector]["present"],
                        "effective": bool(vectors_summary[vector].get("effective")),
                        "confidence": vectors_summary[vector]["confidence"],
                        "total": vectors_summary[vector]["total"],
                        "owners": vectors_summary[vector].get("owners") or {},
                        "app_evidence": bool(vectors_summary[vector].get("app_evidence")),
                    }
                    for vector in requested
                },
                "rasp_sdks": [item["name"] for item in asc_data.get("rasp_sdks") or []],
            },
            "limitations": limitations,
            "errors": errors,
            "timestamp": _now_iso(),
            "cached": False,
        }

        if cache and not errors:
            _memo_put(memo_key, json.loads(json.dumps(profile)))
            try:
                os.makedirs(os.path.dirname(cache_path), exist_ok=True)
                with open(cache_path, "w", encoding="utf-8") as handle:
                    json.dump(profile, handle, ensure_ascii=False)
            except OSError:
                logger.debug("Não foi possível gravar o perfil estático", exc_info=True)
        return profile


def vector_view(profile: Optional[dict], name: str) -> Optional[dict]:
    """Retorna a visão resumida de um vetor do perfil.

    Args:
        profile: Perfil retornado por :func:`build_static_profile`.
        name: ``frida``, ``hooking``, ``root``, ``emulator``,
            ``pinning`` ou ``tamper``.

    Returns:
        Dict com ``present``, ``confidence``, ``findings`` e metadados do
        motor, ou None quando não há perfil disponível.
    """
    if not isinstance(profile, dict) or not profile.get("available"):
        return None
    vector = (profile.get("vectors") or {}).get(name)
    if not isinstance(vector, dict):
        return None
    view = dict(vector)
    view["static_detected"] = bool(vector.get("present"))
    view["effective"] = bool(
        vector.get("effective")
        if "effective" in vector
        else (
            vector.get("present")
            and vector.get("confidence") in ("medium", "high")
        )
    )
    view["engine"] = profile.get("engine")
    view["version"] = profile.get("version")
    view["available"] = True
    view["coverage"] = (profile.get("coverage") or {}).get(name)
    view["owners"] = dict(vector.get("owners") or {})
    view["app_evidence"] = bool(vector.get("app_evidence"))
    view["findings"] = list(vector.get("findings") or [])[:20]
    return view


def app_owned_targets(
    view: Optional[dict], min_confidence: str = "low", limit: int = 40
) -> List[Tuple[str, str]]:
    """Extrai métodos do próprio app achados pelo ASC em um vetor.

    O módulo de instrumentação é genérico: ele não conhece de antemão
    nenhuma classe do app auditado. Esta função é a ponte entre a
    análise estática (que acha código do app relacionado ao vetor) e o
    hook direcionado — a classe/método descoberto aqui é embutido no
    próximo build do módulo e hookado por nome exato, para qualquer app.

    O default de confiança é ``"low"``: a atribuição de ``owner`` já
    filtra biblioteca/SDK conhecido (só passam ``app``/``rasp_sdk``/
    ``unknown``), então o filtro de confiança aqui é redundante com
    esse filtro — e algumas das consultas mais relevantes do vetor
    hooking (ex: inspeção de stack trace) são deliberadamente marcadas
    como confiança baixa por serem um sinal fraco isoladamente, não
    porque a referência seja questionável. Hookar essa observação é
    seguro: o pior caso é não ver nenhuma chamada na janela.

    Args:
        view: Visão de vetor de :func:`vector_view` (ex: ``"hooking"``).
        min_confidence: Confiança mínima do achado (``"low"``,
            ``"medium"`` ou ``"high"``).
        limit: Máximo de alvos retornados (evita builds gigantes).

    Returns:
        Lista de tuplas ``(classe_dalvik, método)`` únicas, só com
        achados cujo ``owner`` é o próprio app e que têm método (achados
        só de classe não dão um ponto de hook específico).
    """
    if not isinstance(view, dict):
        return []
    threshold = _CONFIDENCE_ORDER.get(min_confidence, 1)
    seen: set = set()
    targets: List[Tuple[str, str]] = []
    for item in view.get("findings") or []:
        if not is_app_evidence(item.get("owner")):
            continue
        if _CONFIDENCE_ORDER.get(item.get("confidence"), 0) < threshold:
            continue
        cls = str(item.get("class") or "").strip()
        method = str(item.get("method") or "").strip()
        if not cls or not method:
            continue
        key = (cls, method)
        if key in seen:
            continue
        seen.add(key)
        targets.append(key)
        if len(targets) >= limit:
            break
    return targets


def merge_signature_detection(detection: Optional[dict], view: Optional[dict]) -> dict:
    """Combina a detecção por assinaturas com a visão ASC.

    Args:
        detection: Resultado de ``detect_static``/``detect_pinning``.
        view: Visão do vetor no perfil estático.

    Returns:
        Cópia enriquecida de ``detection``; nunca None.
    """
    merged = dict(detection or {})
    merged.setdefault("static_detected", False)
    merged.setdefault("evidence", [])
    merged.setdefault("types", [])
    if not view:
        merged.setdefault("asc_available", False)
        return merged

    merged["asc"] = view
    merged["asc_available"] = True
    if view.get("effective"):
        merged["static_detected"] = True
        merged["confidence"] = view.get("confidence")
        kinds = [
            item.get("kind")
            for item in view.get("findings") or []
            if item.get("kind")
        ]
        for kind in kinds:
            if kind not in merged["types"]:
                merged["types"].append(kind)
        for item in view.get("findings") or []:
            evidence = item.get("evidence")
            if evidence and evidence not in merged["evidence"]:
                merged["evidence"].append(evidence)
        if not merged.get("primary"):
            merged["primary"] = (view.get("findings") or [{}])[0].get("kind") or "asc"
        details = merged.get("details") or ""
        attribution = "app_evidence=" + (
            "sim" if view.get("app_evidence") else "não"
        )
        merged["details"] = (
            (details + "; " if details else "")
            + f"ASC: {view.get('confidence') or 'n/a'} "
            + f"({view.get('total') or 0} achado(s)); {attribution}"
        )
    elif view.get("present"):
        # Só indícios genéricos (ex.: getStackTrace): não afirmam que o
        # app tem proteção, mas ficam no relatório como contexto.
        merged["asc_weak_only"] = True
        merged["asc_evidence"] = [
            item.get("evidence")
            for item in view.get("findings") or []
            if item.get("evidence")
        ]
    return merged


def _infer_pinning_type(view: dict) -> str:
    """Deduz o tipo de pinning a partir dos achados do ASC."""
    blob = " ".join(
        "{} {}".format(item.get("value", ""), item.get("evidence", ""))
        for item in view.get("findings") or []
    ).lower()
    if "okhttp" in blob or "certificatepinner" in blob:
        return "okhttp"
    if "trustkit" in blob:
        return "trustkit"
    if "networksecurityconfig" in blob or "network_security_config" in blob:
        return "network_security_config"
    if "x509trustmanager" in blob or "trustmanager" in blob:
        return "trust_manager"
    if any(token in blob for token in ("ssl_ctx", "boring", "conscrypt", "publickeypinner")):
        return "native"
    return "asc"


def merge_pinning_detection(detection: Optional[dict], view: Optional[dict]) -> dict:
    """Combina a detecção de SSL pinning com a visão ASC."""
    merged = dict(detection or {})
    merged.setdefault("pinning_detected", False)
    merged.setdefault("type", "none")
    merged.setdefault("evidence", [])
    if not view:
        merged.setdefault("asc_available", False)
        return merged

    merged["asc"] = view
    merged["asc_available"] = True
    if view.get("effective"):
        merged["pinning_detected"] = True
        merged.pop("error", None)
        if merged.get("type") in (None, "", "none"):
            merged["type"] = _infer_pinning_type(view)
        for item in view.get("findings") or []:
            evidence = item.get("evidence")
            if evidence and evidence not in merged["evidence"]:
                merged["evidence"].append(evidence)
        details = merged.get("details") or ""
        merged["details"] = (
            (details + "; " if details else "")
            + f"ASC: {view.get('confidence') or 'n/a'} ({view.get('total') or 0} achado(s))"
        )
    elif view.get("present"):
        # Flutter/Conscrypt/NSC sem <pin-set> provam que o app carrega a
        # tecnologia, não que ele fixa certificados.
        merged["asc_weak_only"] = True
        merged["asc_weak_evidence"] = [
            item.get("evidence")
            for item in view.get("findings") or []
            if item.get("evidence")
        ]
    return merged


__all__ = [
    "build_static_profile",
    "merge_pinning_detection",
    "merge_signature_detection",
    "vector_view",
]
