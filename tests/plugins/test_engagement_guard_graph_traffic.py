"""Tests for the engagement-guard asset graph, coverage ledger and traffic store/proxy."""

import importlib
import importlib.util
import json
import ssl
import sys
import threading
import types
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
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
    graph = importlib.import_module("raphael_plugins.engagement_guard.graph")
    traffic = importlib.import_module("raphael_plugins.engagement_guard.traffic")
    registry_tools = importlib.import_module(
        "raphael_plugins.engagement_guard.registry_tools"
    )
    return mod, graph, traffic, registry_tools


# ---------------------------------------------------------------------------
# Asset graph
# ---------------------------------------------------------------------------


class TestAssetGraph:
    def test_endpoint_derives_root_subdomain_endpoint(self, env):
        _, graph, _, _ = env
        result = graph.observe_asset("endpoint", "https://api.example.com/login?x=1")
        assert result["created"] is True
        assert result["asset"]["kind"] == "endpoint"
        keys = {a["kind"]: a["key"] for a in graph.list_assets()}
        assert keys == {
            "root_domain": "example.com",
            "subdomain": "api.example.com",
            "endpoint": "https://api.example.com/login",
        }

    def test_observe_deduplicates(self, env):
        _, graph, _, _ = env
        first = graph.observe_asset("endpoint", "https://api.example.com/login")
        second = graph.observe_asset(
            "endpoint", "https://api.example.com/login?again=1"
        )
        assert first["created"] is True
        assert second["created"] is False
        assert second["asset"]["id"] == first["asset"]["id"]

    def test_parent_and_child_links_are_derived(self, env):
        _, graph, _, _ = env
        endpoint = graph.observe_asset("endpoint", "https://api.example.com/login")[
            "asset"
        ]
        assets = {a["kind"]: a for a in graph.list_assets()}
        root, sub = assets["root_domain"], assets["subdomain"]
        assert root["id"] in sub["parents"] and sub["id"] in root["children"]
        assert sub["id"] in endpoint["parents"] and endpoint["id"] in sub["children"]

    def test_endpoint_port_creates_service_node(self, env):
        _, graph, _, _ = env
        endpoint = graph.observe_asset(
            "endpoint", "https://api.example.com:8443/login"
        )["asset"]
        service = graph.list_assets("service")[0]
        assert service["key"] == "api.example.com:8443"
        assert service["id"] in endpoint["parents"]

    def test_ip_service_chain(self, env):
        _, graph, _, _ = env
        service = graph.observe_asset("service", "10.0.0.5:443")["asset"]
        ip = graph.list_assets("ip")[0]
        assert ip["key"] == "10.0.0.5"
        assert ip["id"] in service["parents"]

    def test_root_domain_only_for_two_labels(self, env):
        _, graph, _, _ = env
        graph.observe_asset("root_domain", "example.com")
        assert [a["kind"] for a in graph.list_assets()] == ["root_domain"]
        with pytest.raises(ValueError):
            graph.observe_asset("subdomain", "example.com")

    def test_rejects_malformed_values(self, env):
        _, graph, _, _ = env
        for kind, value in (
            ("ip", "not-an-ip"),
            ("root_domain", "localhost"),
            ("endpoint", "/relative"),
            ("service", "host"),
        ):
            with pytest.raises(ValueError):
                graph.observe_asset(kind, value)

    def test_intent_anchors_mark_assets_tested_and_coverage(self, env):
        _, graph, _, _ = env
        asset = graph.observe_asset("endpoint", "https://app.example.com/admin")[
            "asset"
        ]
        intent = graph.add_intent("test IDOR on admin", [asset["id"]])
        assert intent["id"] == "I-1"
        listed = graph.list_assets("endpoint")[0]
        assert any(
            a["ref_id"] == "I-1" and a["kind"] == "intent" for a in listed["anchors"]
        )
        cov = graph.coverage()
        assert cov["by_kind"]["endpoint"] == {"total": 1, "tested": 1, "untested": 0}
        assert cov["by_kind"]["root_domain"]["tested"] == 0
        markdown = graph.coverage_markdown()
        assert "| endpoint | 1 | 1 | 0 |" in markdown

    def test_intent_unknown_asset_rejected(self, env):
        _, graph, _, _ = env
        with pytest.raises(ValueError):
            graph.add_intent("x", ["A-99"])

    def test_fact_links_intent(self, env):
        _, graph, _, _ = env
        asset = graph.observe_asset("endpoint", "https://app.example.com/admin")[
            "asset"
        ]
        graph.add_intent("probe admin", [asset["id"]])
        fact = graph.add_fact(
            "admin panel leaks user ids", intent_id="I-1", asset_ids=[asset["id"]]
        )
        assert fact["id"] == "FA-1"
        assert fact["intent_id"] == "I-1"
        with pytest.raises(ValueError):
            graph.add_fact("x", intent_id="I-99")

    def test_anchor_finding(self, env):
        _, graph, _, _ = env
        asset = graph.observe_asset("endpoint", "https://app.example.com/search")[
            "asset"
        ]
        anchored = graph.anchor_asset(asset["id"], "finding", "F-1", "reflected xss")
        assert anchored["anchors"][0]["ref_id"] == "F-1"
        with pytest.raises(ValueError):
            graph.anchor_asset(asset["id"], "bogus", "x")

    def test_tools_return_json(self, env):
        _, _, _, rt = env
        out = json.loads(
            rt._handle_asset_observe(
                {"kind": "endpoint", "value": "https://app.example.com/"}
            )
        )
        assert out["success"] is True
        listed = json.loads(rt._handle_asset_list({"kind": "root_domain"}))
        assert listed["assets"][0]["key"] == "example.com"
        cov = json.loads(rt._handle_coverage_report({"format": "json"}))
        assert cov["total"] == 3
        bad = json.loads(rt._handle_asset_observe({"kind": "ip", "value": "nope"}))
        assert bad["success"] is False


# ---------------------------------------------------------------------------
# Traffic store, replay, proxy
# ---------------------------------------------------------------------------


class _EchoHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _respond(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        payload = json.dumps(
            {"path": self.path, "method": self.command, "body": body.decode()}
        ).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_GET = do_POST = _respond


@pytest.fixture
def target_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _EchoHandler)
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
    )
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


@pytest.fixture
def tls_target_server(env, target_server):
    """HTTPS echo server presenting a leaf certificate minted by the plugin's recording CA."""
    ca_mod = importlib.import_module("raphael_plugins.engagement_guard.ca")
    cert, key = ca_mod.host_cert_paths("127.0.0.1")
    server = ThreadingHTTPServer(("127.0.0.1", 0), _EchoHandler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(cert), str(key))
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
    )
    thread.start()
    yield f"https://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


class TestTrafficStore:
    def test_record_clips_bodies_and_lists(self, env):
        _, _, traffic, _rt = env
        big = "A" * (traffic.MAX_BODY_BYTES + 500)
        ex = traffic.record_exchange(
            "POST",
            "https://api.example.com/x",
            request_body=big,
            status=200,
            response_body=big,
        )
        assert len(ex["request_body"]) == traffic.MAX_BODY_BYTES
        assert ex["request_truncated"] is True and ex["response_truncated"] is True
        rows = traffic.list_exchanges("api.example.com")
        assert rows[0]["id"] == ex["id"]
        assert "response_body" not in rows[0]
        assert traffic.list_exchanges("other.example.com") == []

    def test_record_requires_absolute_url(self, env):
        _, _, traffic, _ = env
        with pytest.raises(ValueError):
            traffic.record_exchange("GET", "/relative")

    def test_replay_reissues_request_and_records_new_exchange(self, env, target_server):
        _, _, traffic, _ = env
        ex = traffic.record_exchange(
            "POST",
            target_server + "/login",
            request_headers={"X-Test": "1", "Content-Type": "application/json"},
            request_body='{"user":"a"}',
            status=0,
        )
        replay = traffic.replay_exchange(ex["id"])
        assert replay["id"] == "T-2"
        assert replay["note"] == "replay of T-1"
        assert replay["status"] == 200
        body = json.loads(replay["response_body"])
        assert body == {"path": "/login", "method": "POST", "body": '{"user":"a"}'}

    def test_replay_unknown_exchange_errors(self, env):
        _, _, traffic, _ = env
        with pytest.raises(ValueError):
            traffic.replay_exchange("T-404")


class TestHarImportExport:
    def test_import_har_records_exchanges_with_headers_and_base64(self, env):
        _, _, traffic, _ = env
        import base64

        har = {
            "log": {
                "version": "1.2",
                "entries": [
                    {
                        "request": {
                            "method": "POST",
                            "url": "https://api.example.com/login",
                            "headers": [{"name": "X-A", "value": "1"}],
                            "postData": {"text": "a=1"},
                        },
                        "response": {
                            "status": 200,
                            "headers": [
                                {"name": "Content-Type", "value": "text/plain"}
                            ],
                            "content": {
                                "text": base64.b64encode(b"hello").decode(),
                                "encoding": "base64",
                            },
                        },
                    },
                    {
                        "request": {
                            "method": "GET",
                            "url": "https://api.example.com/next",
                        },
                        "response": {"status": 204},
                    },
                ],
            }
        }
        created = traffic.import_har(json.dumps(har))
        assert len(created) == 2
        first = created[0]
        assert first["request_headers"] == {"X-A": "1"}
        assert first["response_body"] == "hello"
        assert first["note"] == "har import"
        assert created[1]["status"] == 204

    def test_import_rejects_bad_har(self, env):
        _, _, traffic, _ = env
        with pytest.raises(ValueError):
            traffic.import_har("{not json")
        with pytest.raises(ValueError):
            traffic.import_har({"log": {}})

    def test_export_har_roundtrips(self, env):
        _, _, traffic, _ = env
        traffic.record_exchange(
            "GET", "https://api.example.com/x", status=200, response_body="ok"
        )
        har = traffic.export_har()
        assert har["log"]["entries"][0]["request"]["url"] == "https://api.example.com/x"
        created = traffic.import_har(har)
        assert created[0]["status"] == 200 and created[0]["response_body"] == "ok"

    def test_har_tool_handlers(self, env):
        _, _, _, rt = env
        har = json.dumps(
            {
                "log": {
                    "entries": [
                        {
                            "request": {
                                "method": "GET",
                                "url": "https://api.example.com/x",
                            },
                            "response": {"status": 200},
                        }
                    ]
                }
            }
        )
        imported = json.loads(rt._handle_traffic_import_har({"har": har}))
        assert imported["success"] is True and imported["imported"] == 1
        exported = json.loads(rt._handle_traffic_export_har({}))
        assert exported["success"] is True
        assert (
            exported["har"]["log"]["entries"][0]["request"]["url"]
            == "https://api.example.com/x"
        )


class TestRecordingProxy:
    def test_proxy_forwards_and_records_exchange(self, env, target_server):
        _, _, traffic, _ = env
        proxy = traffic.RecordingProxy(port=0)
        proxy.start()
        try:
            opener = urllib.request.build_opener(
                urllib.request.ProxyHandler({"http": proxy.url})
            )
            opener.addheaders = []
            with opener.open(target_server + "/through?q=1", timeout=10) as resp:
                assert resp.status == 200
                assert json.loads(resp.read().decode())["path"] == "/through?q=1"
            rows = traffic.list_exchanges("127.0.0.1")
            assert rows[0]["status"] == 200
            assert rows[0]["method"] == "GET"
            assert rows[0]["url"].endswith("/through?q=1")
            assert rows[0]["note"] == "proxy capture"
        finally:
            proxy.stop()

    def test_connect_mitm_captures_https_exchange(self, env, tls_target_server):
        _, _, traffic, _ = env
        ca_mod = importlib.import_module("raphael_plugins.engagement_guard.ca")
        proxy = traffic.RecordingProxy(port=0)
        proxy.start()
        try:
            ctx = ssl.create_default_context(cafile=str(ca_mod.ca_cert_path()))
            opener = urllib.request.build_opener(
                urllib.request.ProxyHandler({"https": proxy.url}),
                urllib.request.HTTPSHandler(context=ctx),
            )
            with opener.open(tls_target_server + "/secure?q=1", timeout=10) as resp:
                assert resp.status == 200
                assert json.loads(resp.read().decode())["path"] == "/secure?q=1"
            rows = traffic.list_exchanges("127.0.0.1")
            assert rows[0]["note"] == "tls proxy capture"
            assert rows[0]["url"].endswith("/secure?q=1")
        finally:
            proxy.stop()

    def test_tool_handlers(self, env, target_server):
        _, _, _, rt = env
        recorded = json.loads(
            rt._handle_traffic_record(
                {
                    "method": "GET",
                    "url": target_server + "/x",
                    "status": 200,
                    "response_body": "ok",
                }
            )
        )
        assert recorded["success"] is True
        listed = json.loads(rt._handle_traffic_list({"host": "127.0.0.1"}))
        assert listed["exchanges"][0]["id"] == recorded["exchange"]["id"]
        replayed = json.loads(
            rt._handle_traffic_replay({"exchange_id": recorded["exchange"]["id"]})
        )
        assert replayed["success"] is True and replayed["exchange"]["status"] == 200
