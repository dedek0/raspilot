"""Minimal dedicated tests for paths.py."""

from __future__ import annotations

from pathlib import Path

import paths


def test_home_and_cache_follow_env(monkeypatch, tmp_path):
    monkeypatch.setenv("RASPILOT_HOME", str(tmp_path / "home"))
    monkeypatch.delenv("RASPILOT_CACHE_DIR", raising=False)
    monkeypatch.delenv("RASPILOT_STATIC_CACHE_DIR", raising=False)
    assert paths.home() == tmp_path / "home"
    assert paths.cache_dir("apk") == tmp_path / "home" / "cache" / "apk"
    assert paths.static_cache_dir() == tmp_path / "home" / "cache" / "static"
    monkeypatch.setenv("RASPILOT_CACHE_DIR", str(tmp_path / "cache"))
    assert paths.cache_dir("x") == tmp_path / "cache" / "x"
    monkeypatch.setenv("RASPILOT_STATIC_CACHE_DIR", str(tmp_path / "static"))
    assert paths.static_cache_dir() == tmp_path / "static"


def test_state_dir_priority(monkeypatch, tmp_path):
    monkeypatch.setenv("RASPILOT_HOME", str(tmp_path / "home"))
    monkeypatch.delenv("RASPILOT_STATE_DIR", raising=False)
    assert paths.state_dir() == tmp_path / "home" / "sessions"
    monkeypatch.setenv("RASPILOT_STATE_DIR", str(tmp_path / "env-state"))
    assert paths.state_dir() == tmp_path / "env-state"
    assert paths.state_dir(tmp_path / "explicit") == tmp_path / "explicit"


def test_auxiliary_dirs(monkeypatch, tmp_path):
    monkeypatch.setenv("RASPILOT_HOME", str(tmp_path / "home"))
    assert paths.keys_dir() == tmp_path / "home" / "keys"
    assert paths.gadgets_dir() == tmp_path / "home" / "gadgets"
    assert paths.repack_dir() == tmp_path / "home" / "repack"
    assert paths.avd_config_path() == tmp_path / "home" / "avd.json"
