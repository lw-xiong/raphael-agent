"""Tests for the engagement-guard evidence-bound findings ledger."""

import base64
import gzip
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
def mod(tmp_path, monkeypatch):
    home = tmp_path / ".raphael"
    home.mkdir()
    monkeypatch.setenv("RAPHAEL_HOME", str(home))
    return _load_plugin()


def _record(mod, **overrides):
    args = {
        "title": "Reflected XSS",
        "target": "https://app.example.com/search",
        "summary": "q reflected unescaped",
        "evidence": "<script>alert(1)</script>",
        "proof": "<html><body><script>alert(1)</script></body></html>",
        "severity": "high",
    }
    args.update(overrides)
    return json.loads(mod._handle_finding_record(args))


class TestLedgerRecord:
    def test_record_with_supporting_proof_is_verified(self, mod):
        out = _record(mod)
        assert out["success"] is True
        finding = out["finding"]
        assert finding["id"] == "F-1"
        assert finding["verified"] is True
        assert finding["proof_strength"] == "proof-bound"

    def test_record_without_proof_stays_unverified(self, mod):
        out = _record(mod, proof="")
        assert out["finding"]["verified"] is False
        assert out["finding"]["proof_strength"] == "unverified-claim"

    def test_record_with_absent_quote_stays_unverified(self, mod):
        out = _record(mod, proof="<html>clean page</html>")
        assert out["finding"]["verified"] is False

    def test_record_requires_title_target_evidence(self, mod):
        out = _record(mod, evidence="")
        assert out["success"] is False

    def test_ids_increment_and_persist(self, mod):
        assert _record(mod)["finding"]["id"] == "F-1"
        assert _record(mod, title="CSRF")["finding"]["id"] == "F-2"
        listed = json.loads(mod._handle_finding_list({}))
        assert [f["id"] for f in listed["findings"]] == ["F-1", "F-2"]

    def test_gzip_base64_proof_supports_quote(self, mod):
        blob = base64.b64encode(
            gzip.compress(b"<html>secret=<script>alert(1)</script></html>")
        ).decode()
        out = _record(mod, proof=blob)
        assert out["finding"]["verified"] is True

    def test_base64_deflate_proof_supports_quote(self, mod):
        import zlib

        blob = base64.b64encode(zlib.compress(b"<script>alert(1)</script>")).decode()
        out = _record(mod, proof=blob)
        assert out["finding"]["verified"] is True


class TestLedgerVerifyRetest:
    def test_verify_upgrades_unverified_finding(self, mod):
        fid = _record(mod, proof="")["finding"]["id"]
        out = json.loads(
            mod._handle_finding_verify(
                {
                    "finding_id": fid,
                    "proof": "<script>alert(1)</script>",
                    "quote": "<script>alert(1)</script>",
                }
            )
        )
        assert out["success"] is True
        assert out["finding"]["verified"] is True

    def test_verify_rejects_non_verbatim_quote(self, mod):
        fid = _record(mod, proof="")["finding"]["id"]
        out = json.loads(
            mod._handle_finding_verify(
                {
                    "finding_id": fid,
                    "proof": "<script>alert(1)</script>",
                    "quote": "alert(2)",
                }
            )
        )
        assert out["success"] is False
        assert out["finding"]["verified"] is False
        assert "verbatim" in out["error"]

    def test_retest_still_reproducible_keeps_open_and_evidence(self, mod):
        fid = _record(mod)["finding"]["id"]
        out = json.loads(
            mod._handle_finding_retest(
                {"finding_id": fid, "result": "Still reproducible", "note": "v2.1"}
            )
        )
        assert out["finding"]["status"] == "open"
        assert out["finding"]["evidence"] == "<script>alert(1)</script>"
        assert out["finding"]["retest"]["result"] == "Still reproducible"

    def test_retest_fixed_closes_finding_and_keeps_proof(self, mod):
        fid = _record(mod)["finding"]["id"]
        out = json.loads(
            mod._handle_finding_retest(
                {"finding_id": fid, "result": "Fixed", "fixed_version": "2.2"}
            )
        )
        assert out["finding"]["status"] == "fixed"
        assert out["finding"]["verified"] is True
        assert out["finding"]["proof"]

    def test_retest_rejects_unknown_result(self, mod):
        fid = _record(mod)["finding"]["id"]
        out = json.loads(
            mod._handle_finding_retest({"finding_id": fid, "result": "maybe"})
        )
        assert out["success"] is False

    def test_unknown_finding_id_is_error(self, mod):
        out = json.loads(
            mod._handle_finding_verify(
                {"finding_id": "F-99", "proof": "x", "quote": "x"}
            )
        )
        assert out["success"] is False

    def test_list_filter_fixed_and_verified(self, mod):
        fid = _record(mod)["finding"]["id"]
        _record(mod, title="Unverified", proof="")
        mod._handle_finding_retest({"finding_id": fid, "result": "Fixed"})
        fixed = json.loads(mod._handle_finding_list({"status": "fixed"}))["findings"]
        verified = json.loads(mod._handle_finding_list({"status": "verified"}))[
            "findings"
        ]
        assert [f["id"] for f in fixed] == ["F-1"]
        assert [f["id"] for f in verified] == ["F-1"]

    def test_markdown_report_has_table_and_retest(self, mod):
        fid = _record(mod)["finding"]["id"]
        mod._handle_finding_retest({"finding_id": fid, "result": "Still reproducible"})
        report = mod._handle_finding_report({})
        assert "| F-1 | Reflected XSS |" in report
        assert "proof-bound" in report
        assert "Still reproducible" in report

    def test_json_report(self, mod):
        _record(mod)
        report = json.loads(mod._handle_finding_report({"format": "json"}))
        assert report["success"] is True
        assert len(report["findings"]) == 1


class TestRegistrationWithTools:
    def test_register_registers_hooks_and_tools(self, tmp_path, monkeypatch):
        monkeypatch.setenv("RAPHAEL_HOME", str(tmp_path))
        mod = _load_plugin()
        hooks, tools = [], []

        class Ctx:
            def get_config(self, key, default=None):
                return default

            def register_hook(self, name, cb):
                hooks.append(name)

            def register_tool(self, **kw):
                tools.append(kw["name"])

            def register_cli_command(self, **_kw):
                pass

        mod.register(Ctx())
        assert hooks == ["pre_tool_call", "transform_tool_result"]
        assert tools == [
            "finding_record",
            "finding_verify",
            "finding_retest",
            "finding_list",
            "finding_report",
            "asset_observe",
            "asset_list",
            "asset_import",
            "asset_anchor",
            "intent_add",
            "fact_add",
            "coverage_report",
            "traffic_record",
            "traffic_list",
            "traffic_import_har",
            "traffic_export_har",
            "traffic_replay",
        ]
