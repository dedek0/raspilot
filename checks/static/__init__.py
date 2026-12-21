"""RASPilot — camada de análise estática do APK.

A camada usa o Droid ASC (``droidasc``), dependência obrigatória,
para obter manifesto decodificado, lista de classes e referências de
string/tipo/método com o método que contém a referência. Não há
fallback para varredura de bytes.

O resultado é um ``StaticProfile`` serializável em JSON, consumido pelos
checks. A análise estática é evidência de *existência* da proteção; ela
não prova que a checagem foi executada em runtime.

Marca: RASPilot — Piloto Automático de Auditoria RASP para Android.
"""

from __future__ import annotations

from checks.static.engine import (
    ASC_UNAVAILABLE_MESSAGE,
    AscUnavailableError,
    asc_available,
    require_asc,
)
from checks.static.profile import (
    app_owned_targets,
    build_static_profile,
    merge_pinning_detection,
    merge_signature_detection,
    vector_view,
)

__all__ = [
    "ASC_UNAVAILABLE_MESSAGE",
    "AscUnavailableError",
    "app_owned_targets",
    "asc_available",
    "build_static_profile",
    "merge_pinning_detection",
    "merge_signature_detection",
    "require_asc",
    "vector_view",
]
