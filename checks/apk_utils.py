"""RASPilot — Utilitários compartilhados de análise de APK.

Funções reutilizadas pelos checks que inspecionam o APK baixado do
dispositivo (SSL Pinning e Anti-Hooking): download via ``pm path`` +
``adb pull``, busca de assinaturas (ASCII e UTF-16LE) e varredura das
entradas relevantes (Manifest binário, DEX, libs nativas e assets).

Mantém os dois checks com exatamente o mesmo comportamento de scan,
sem duplicar a lógica de leitura/early-stop do zip.

Marca: RASPilot — Piloto Automático de Auditoria RASP para Android.
"""

from __future__ import annotations

import hashlib
import logging
import os
import re
import zipfile
from typing import Dict, List, Tuple

import paths

logger = logging.getLogger("raspilot.checks.apk_utils")

# Forma das assinaturas: (tipo, [(needle_bytes, descrição), ...]).
# A ordem das needles define a prioridade de evidências dentro do tipo.
Signature = Tuple[str, List[Tuple[bytes, str]]]

# Teto de bytes lidos por entrada do APK (Manifest/DEX relevantes ficam
# bem abaixo disso; blobs maiores só desperdiçam memória do host).
BLOB_CAP = 8 * 1024 * 1024


def contains_bytes(blob: bytes, needle: bytes) -> bool:
    """Procura um needle (ASCII ou UTF-16LE) em um blob de bytes.

    O AndroidManifest.binário pode armazenar strings em UTF-16LE
    (API < 30) ou UTF-8 — por isso a dupla busca.

    Args:
        blob: Bytes a inspecionar.
        needle: Padrão ASCII a localizar.

    Returns:
        True se encontrado em qualquer codificação.
    """
    utf16 = needle.decode("ascii", errors="ignore").encode("utf-16le")
    if needle in blob:
        return True
    return bool(utf16) and utf16 in blob


def _apk_cache_dir(package_name: str, remotes: List[str]) -> str:
    """Calcula o diretório de cache estável para os APKs do pacote.

    A chave inclui os caminhos remotos (que contêm o hash da versão
    instalada), então uma atualização do app gera um novo cache.

    Args:
        package_name: Package name do app.
        remotes: Caminhos remotos retornados por ``pm path``.

    Returns:
        Caminho absoluto do diretório de cache.
    """
    root = str(paths.cache_dir("apk"))
    digest = hashlib.sha1(
        (package_name + "\n" + "\n".join(remotes)).encode("utf-8", errors="ignore")
    ).hexdigest()[:16]
    slug = re.sub(r"[^a-zA-Z0-9._-]+", "_", package_name).strip("_") or "app"
    return os.path.join(root, f"{slug}_{digest}")


def _valid_apk(path: str) -> bool:
    """Confere se o arquivo é um APK/ZIP legível (sem descomprimir tudo)."""
    try:
        with zipfile.ZipFile(path, "r") as archive:
            return bool(archive.namelist())
    except (OSError, zipfile.BadZipFile, RuntimeError):
        return False


def pull_apk(dm: object, package_name: str, dest_dir: str) -> List[str]:
    """Baixa (ou reutiliza do cache) o(s) APK(s) de um app para o host.

    Args:
        dm: Instância de ``DeviceManager`` (ou fake compatível).
        package_name: Package name do app alvo.
        dest_dir: Diretório local de destino (fallback se o cache estiver
            desativado/indisponível).

    Returns:
        Lista de caminhos locais dos APKs baixados (vazia se falhar).
    """
    from validation import validate_package_name
    package_name = validate_package_name(package_name)
    res = dm.run_shell(f"pm path {package_name}", timeout=15)
    if not res["ok"] or not res["stdout"]:
        logger.warning("pm path falhou para %s: %s", package_name, res["stderr"])
        return []

    remotes: List[str] = []
    for line in res["stdout"].splitlines():
        line = line.strip()
        if line.startswith("package:"):
            remotes.append(line[len("package:"):])
    if not remotes:
        return []

    use_cache = os.environ.get("RASPILOT_APK_CACHE", "1") != "0"
    target_dir = dest_dir
    if use_cache:
        try:
            target_dir = _apk_cache_dir(package_name, remotes)
            os.makedirs(target_dir, exist_ok=True)
            cached = [
                os.path.join(target_dir, os.path.basename(remote) or f"{package_name}.apk")
                for remote in remotes
            ]
            if all(_valid_apk(p) for p in cached):
                logger.debug("APK em cache: %s", target_dir)
                return cached
        except OSError:
            logger.debug("Cache de APK indisponível; usando destino temporário", exc_info=True)
            target_dir = dest_dir

    try:
        os.makedirs(target_dir, exist_ok=True)
    except OSError:
        logger.warning("Não foi possível criar %s", target_dir, exc_info=True)
        return []

    local_paths: List[str] = []
    for remote in remotes:
        local = os.path.join(
            target_dir, os.path.basename(remote) or f"{package_name}.apk"
        )
        partial = local + ".part"
        try:
            # APKs modernos podem ser grandes — timeout generoso.
            dm._run_adb(["pull", remote, partial], timeout=300)
            if not os.path.isfile(partial) or not _valid_apk(partial):
                raise ValueError("APK baixado inválido ou incompleto")
            os.replace(partial, local)
            local_paths.append(local)
        except Exception:
            logger.warning("Falha ao baixar %s", remote, exc_info=True)
            try:
                os.remove(partial)
            except OSError:
                pass
            return []
    return local_paths


def _is_scannable_entry(name: str) -> bool:
    """Define quais entradas do APK valem a pena ler.

    Inclui o Manifest binário, DEX, libs nativas, resources e os bundles
    de frameworks cross-platform (React Native/Hermes) e arquivos JS.
    Todos são lidos com :data:`BLOB_CAP`, um blob por vez.

    Args:
        name: Caminho da entrada dentro do zip.

    Returns:
        True para Manifest binário, DEX, libs nativas, resources,
        assets de framework e bundles/JS.
    """
    return (
        name == "AndroidManifest.xml"
        or name == "resources.arsc"
        or name.endswith(".dex")
        or name.startswith("lib/") and name.endswith(".so")
        or name.startswith("assets/flutter_assets")
        or name.startswith("res/xml/")
        # React Native / Hermes / JS bundles (ex:
        # assets/index.android.bundle, assets/app.js).
        or name.endswith((".bundle", ".js", ".jsbundle", ".hbc"))
    )


def scan_apk(apk_path: str, signatures: List[Signature]) -> Dict[str, List[str]]:
    """Inspeciona um APK por assinaturas.

    Procura as assinaturas nas entradas relevantes (ver
    :func:`_is_scannable_entry`) e também nos nomes das entradas (ex:
    ``lib/arm64-v8a/libflutter.so``). O scan para cedo quando todas as
    assinaturas casam e processa um blob por vez (sem acumular centenas
    de MB do APK em memória). Bundles grandes (React Native/Hermes,
    ``resources.arsc``) são lidos até :data:`BLOB_CAP` por streaming.

    Args:
        apk_path: Caminho local do APK.
        signatures: Lista ``(tipo, [(needle, descrição), ...])``.

    Returns:
        Dict ``{tipo: [evidências]}`` apenas com tipos encontrados.

    Raises:
        zipfile.BadZipFile: se o arquivo não for um APK válido.
    """
    try:
        zf = zipfile.ZipFile(apk_path)
    except (zipfile.BadZipFile, OSError) as exc:
        raise zipfile.BadZipFile(f"{apk_path}: {exc}") from exc

    found: Dict[str, List[str]] = {}
    pending = [
        (sig_type, needle, description)
        for sig_type, needles in signatures
        for needle, description in needles
    ]
    interesting: List[str] = []

    def _scan_blob(blob: bytes) -> None:
        nonlocal pending
        remaining = []
        for sig_type, needle, description in pending:
            if contains_bytes(blob, needle):
                found.setdefault(sig_type, []).append(description)
            else:
                remaining.append((sig_type, needle, description))
        pending = remaining

    with zf:
        for info in zf.infolist():
            if not pending:
                break
            name = info.filename
            if _is_scannable_entry(name):
                interesting.append(name)
                try:
                    with zf.open(name) as handle:
                        _scan_blob(handle.read(BLOB_CAP))
                except (OSError, RuntimeError, zipfile.BadZipFile):
                    logger.debug("Não foi possível ler %s do APK", name)

        # Nomes das entradas também são evidência (ex: lib/libflutter.so).
        if pending and interesting:
            _scan_blob("\n".join(interesting).encode("utf-8", errors="ignore"))

    return found
