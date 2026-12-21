"""Documentation contract tests (#19)."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _doc(name: str) -> str:
    return (ROOT / name).read_text(encoding="utf-8")


def test_readme_language_swap_and_links():
    readme = _doc("README.md")
    readme_pt = _doc("README.pt.md")
    reference = _doc("REFERENCE.md")
    reference_pt = _doc("REFERENCE.pt.md")

    assert "[Versão em português](README.pt.md)" in readme
    assert "**Android RASP audit autopilot.**" in readme
    assert "[English version](README.md)" in readme_pt
    assert "Piloto automático de auditoria RASP" in readme_pt
    assert "[Versão em português](REFERENCE.pt.md)" in reference
    assert "[English version](REFERENCE.md)" in reference_pt
    old_en = ("README." + "en.md", "REFERENCE." + "en.md")
    for old in old_en:
        assert not (ROOT / old).exists()


def test_no_stale_doc_filenames_in_repo_docs():
    for path in list(ROOT.glob("*.md")) + list((ROOT / "examples").rglob("*.md")):
        text = path.read_text(encoding="utf-8")
        for old in ("README." + "en.md", "REFERENCE." + "en.md"):
            assert old not in text, path


def test_readme_documents_static_basic_full_workflow():
    readme = _doc("README.md")
    for command in (
        "--stage static --apk",
        "--stage basic",
        "--stage full",
        "--stage report",
    ):
        assert command in readme
    assert "Droid ASC" in readme
    assert "mandatory" in readme.lower()
    assert ("pip install -r requirements-" + "static.txt") not in readme
    assert "optional" not in readme.lower().split("droid asc")[1].split("\n")[0]


def test_reference_documents_verdict_convention_contract():
    reference = _doc("REFERENCE.md")
    section = reference.split("## Verdict convention", 1)[1].split("\n## ", 1)[0]
    for needle in (
        "Self-report is never bypass success",
        "Death needs an attributed RASP cause",
        "Query/read without reaction never defeats a bypass",
        "No protection → `N/A` with a reason",
        "evidence_strength",
        "pin",
        "tls_only",
        "config_only",
        "neutralized",
        "masked",
    ):
        assert needle in section, needle
    for check in (
        "anti_root", "anti_frida", "anti_hooking", "anti_tampering",
        "ssl_pinning", "anti_proxy", "anti_emulator",
    ):
        assert check in section


def test_docs_do_not_reference_removed_stages_or_flags():
    for name in ("README.md", "README.pt.md", "REFERENCE.md", "REFERENCE.pt.md"):
        text = _doc(name)
        assert not re.search(r"--stage\s+(detect|bypass)\b", text), name
        assert ("--static" + "-engine") not in text, name
        assert not re.search(r"\|\s*`detect`\s*\|", text), name
        assert not re.search(r"\|\s*`bypass`\s*\|", text), name


def test_reference_documents_mcp_contract_and_examples_update():
    reference = _doc("REFERENCE.md")
    assert "raspilot_generate_report" in reference
    assert "static`, `basic` or `full" in reference
    assert "raspilot_run_check" in reference
    assert "invalid_session_state" in reference
    examples = _doc("examples/mcp/README.md")
    assert "raspilot_generate_report" in examples
    assert "raspilot_test_repack" in examples
