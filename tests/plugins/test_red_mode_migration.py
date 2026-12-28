"""Tests for the red-mode plugin legacy state-dir migration (engagement-guard → red-mode)."""

import importlib
import importlib.util
import sys
import types
from pathlib import Path

import pytest


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _load_plugin():
    plugin_dir = _repo_root() / "plugins" / "red-mode"
    if "raphael_plugins" not in sys.modules:
        ns = types.ModuleType("raphael_plugins")
        ns.__path__ = []
        sys.modules["raphael_plugins"] = ns
    name = "raphael_plugins.red_mode"
    spec = importlib.util.spec_from_file_location(
        name,
        plugin_dir / "__init__.py",
        submodule_search_locations=[str(plugin_dir)],
    )
    mod = importlib.util.module_from_spec(spec)
    mod.__package__ = name
    mod.__path__ = [str(plugin_dir)]
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def env(tmp_path, monkeypatch):
    home = tmp_path / ".raphael"
    home.mkdir()
    monkeypatch.setenv("RAPHAEL_HOME", str(home))
    _load_plugin()
    store = importlib.import_module("raphael_plugins.red_mode.store")
    yield store, home


def test_legacy_dir_moves_once(env):
    store, home = env
    legacy = home / "engagement-guard"
    legacy.mkdir()
    (legacy / "findings.json").write_text("{}", encoding="utf-8")
    target = store.state_dir()
    assert target == home / "red-mode"
    assert (target / "findings.json").exists()
    assert not legacy.exists()
    assert store.state_dir() == target


def test_existing_target_wins_and_legacy_left_alone(env):
    store, home = env
    legacy = home / "engagement-guard"
    target = home / "red-mode"
    legacy.mkdir()
    (legacy / "old.json").write_text("{}", encoding="utf-8")
    target.mkdir()
    (target / "new.json").write_text("{}", encoding="utf-8")
    assert store.state_dir() == target
    assert (legacy / "old.json").exists()
    assert (target / "new.json").exists()
