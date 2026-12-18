"""Tests for engagement-guard encryption at rest and bulk asset import."""

import importlib
import importlib.util
import json
import sys
import types
from pathlib import Path

import pytest


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _load_plugin():
    plugin_dir = _repo_root() / "plugins" / "engagement-guard"
    if "raphael_plugins" not in sys.modules:
        ns = types.ModuleType("raphael_plugins")
        ns.__path__ = []
        sys.modules["raphael_plugins"] = ns
    name = "raphael_plugins.engagement_guard"
    spec = importlib.util.spec_from_file_location(
        name, plugin_dir / "__init__.py", submodule_search_locations=[str(plugin_dir)]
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
    mod = _load_plugin()
    store = importlib.import_module("raphael_plugins.engagement_guard.store")
    store.configure(encrypt=False)
    ledger = importlib.import_module("raphael_plugins.engagement_guard.ledger")
    graph = importlib.import_module("raphael_plugins.engagement_guard.graph")
    traffic = importlib.import_module("raphael_plugins.engagement_guard.traffic")
    rt = importlib.import_module("raphael_plugins.engagement_guard.registry_tools")
    yield mod, store, ledger, graph, traffic, rt, home
    store.configure(encrypt=False)


class TestEncryptionAtRest:
    def test_encrypted_stores_are_opaque_and_roundtrip(self, env):
        _, store, ledger, graph, traffic, _, home = env
        store.configure(encrypt=True)
        finding = ledger.record_finding(
            "SQLi",
            "https://app.example.com/q",
            "quote",
            "SECRET_QUOTE",
            proof="SECRET_QUOTE",
        )
        graph.observe_asset("endpoint", "https://app.example.com/hidden")
        exchange = traffic.record_exchange(
            "GET",
            "https://app.example.com/hidden",
            status=200,
            response_body="SECRET_BODY",
        )
        base = home / "engagement-guard"
        for name in ("findings.json", "graph.json", "traffic.json"):
            raw = (base / name).read_text(encoding="utf-8")
            assert raw.startswith("EG-FERNET:v1:")
            assert "SECRET" not in raw and "app.example.com" not in raw
        key = base / "store.key"
        assert key.exists()
        assert ledger.list_findings()[0]["id"] == finding["id"]
        assert (
            graph.list_assets("endpoint")[0]["key"] == "https://app.example.com/hidden"
        )
        assert traffic.get_exchange(exchange["id"])["response_body"] == "SECRET_BODY"

    def test_plaintext_store_readable_with_encryption_on(self, env):
        _, store, ledger, _, _, _, home = env
        store.configure(encrypt=False)
        fid = ledger.record_finding(
            "A", "https://app.example.com/", "", "quote", proof=""
        )["id"]
        assert (
            not (home / "engagement-guard" / "findings.json")
            .read_text(encoding="utf-8")
            .startswith("EG-FERNET:v1:")
        )
        store.configure(encrypt=True)
        assert ledger.list_findings()[0]["id"] == fid
        ledger.record_finding("B", "https://app.example.com/b", "", "quote", proof="")
        raw = (home / "engagement-guard" / "findings.json").read_text(encoding="utf-8")
        assert raw.startswith("EG-FERNET:v1:")
        store.configure(encrypt=False)
        assert len(ledger.list_findings()) == 2

    def test_register_reads_encrypt_setting(self, env):
        mod, store, _, _, _, _, _ = env
        assert store.enabled() is False

        class Ctx:
            def get_config(self, key, default=None):
                if key == "encrypt_at_rest":
                    return True
                return default

            def register_hook(self, *_args):
                pass

            def register_tool(self, **_kw):
                pass

            def register_cli_command(self, **_kw):
                pass

        mod.register(Ctx())
        assert store.enabled() is True


class TestAssetImport:
    def test_import_scopesentry_style_dict(self, env):
        _, _, _, graph, _, _, _ = env
        payload = {
            "domains": ["example.com"],
            "subdomains": ["api.example.com", "www.example.com"],
            "ips": ["10.0.0.5"],
            "sites": ["https://app.example.com"],
            "endpoints": ["https://api.example.com/v1/users"],
        }
        result = graph.import_assets(payload)
        assert result["errors"] == []
        kinds = {a["kind"] for a in graph.list_assets()}
        assert {"root_domain", "subdomain", "ip", "app", "endpoint"} <= kinds
        assert result["created"]

    def test_import_csv_and_plain_lines(self, env):
        _, _, _, graph, _, _, _ = env
        csv_text = "root_domain,example.com\nsubdomain,api.example.com\nservice,10.0.0.5,443\nhttps://app.example.com/x\n"
        result = graph.import_assets(csv_text)
        keys = {(a["kind"], a["key"]) for a in graph.list_assets()}
        assert ("subdomain", "api.example.com") in keys
        assert ("service", "10.0.0.5:443") in keys
        assert ("endpoint", "https://app.example.com/x") in keys
        assert ("root_domain", "example.com") in keys
        assert result["errors"] == []

    def test_import_dedupes_existing_assets(self, env):
        _, _, _, graph, _, _, _ = env
        graph.observe_asset("endpoint", "https://app.example.com/x")
        result = graph.import_assets(
            [{"kind": "endpoint", "value": "https://app.example.com/x"}]
        )
        assert result["created"] == []
        assert result["existing"][0]["key"] == "https://app.example.com/x"

    def test_import_reports_bad_items_and_returns_json(self, env):
        _, _, _, graph, _, rt, _ = env
        result = graph.import_assets(
            [{"kind": "ip", "value": "not-an-ip"}, {"kind": "bogus", "value": "x"}]
        )
        assert len(result["errors"]) == 2
        out = json.loads(rt._handle_asset_import({"payload": "ip,192.0.2.10\n"}))
        assert out["success"] is True
        assert out["created"][0]["key"] == "192.0.2.10"

    def test_import_json_string_payload(self, env):
        _, _, _, graph, _, rt, _ = env
        payload = json.dumps(
            {"subdomains": ["a.example.com"], "endpoints": ["https://a.example.com/"]}
        )
        out = json.loads(rt._handle_asset_import({"payload": payload}))
        assert out["success"] is True
        assert any(
            a["key"] == "https://a.example.com/" for a in graph.list_assets("endpoint")
        )
