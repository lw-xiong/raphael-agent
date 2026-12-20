"""Tests for the PR #7 review fixes: strict-X.509 certs, host sanitisation, deny-only scope,
decrypt-failure surfacing, tampered replay, and real PluginManager discovery.
"""

import importlib
import importlib.util
import json
import socket
import ssl
import sys
import threading
import types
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


def _sub(name: str):
    return importlib.import_module(f"raphael_plugins.engagement_guard.{name}")


@pytest.fixture
def env(tmp_path, monkeypatch):
    home = tmp_path / ".raphael"
    home.mkdir()
    monkeypatch.setenv("RAPHAEL_HOME", str(home))
    monkeypatch.setenv("RAPHAEL_BUNDLED_PLUGINS", str(_repo_root() / "plugins"))
    _load_plugin()
    yield home


# ---------------------------------------------------------------------------
# Recording CA: strict X.509 + host sanitisation
# ---------------------------------------------------------------------------


class TestStrictX509:
    def test_ca_carries_subject_key_identifier(self, env):
        ca = _sub("ca")
        _, key_path = ca.ensure_ca()
        assert key_path.exists()
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization

        cert = x509.load_pem_x509_certificate(ca.ca_cert_path().read_bytes())
        cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier)

    def test_leaf_carries_authority_key_identifier(self, env):
        ca = _sub("ca")
        cert_path, _ = ca.host_cert_paths("leaf.example.com")
        from cryptography import x509

        cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
        ext = cert.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier)
        assert ext.value.key_identifier

    def test_leaf_verifies_under_strict_x509(self, env):
        """Python 3.13+ defaults to VERIFY_X509_STRICT; the minted leaf must survive a handshake."""
        ca = _sub("ca")
        ca.ensure_ca()
        cert_path, key_path = ca.host_cert_paths("strict.example.com")
        server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_ctx.load_cert_chain(str(cert_path), str(key_path))
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)

        def serve():
            conn, _ = listener.accept()
            try:
                server_ctx.wrap_socket(conn, server_side=True).close()
            except OSError:
                pass

        threading.Thread(target=serve, daemon=True).start()
        client_ctx = ssl.create_default_context(cafile=str(ca.ca_cert_path()))
        client_ctx.verify_flags |= ssl.VERIFY_X509_STRICT
        with socket.create_connection(listener.getsockname(), timeout=15) as raw:
            with client_ctx.wrap_socket(
                raw, server_hostname="strict.example.com"
            ) as tls:
                assert tls.version()
        listener.close()

    def test_cached_ca_without_ski_is_regenerated(self, env):
        ca = _sub("ca")
        ca.ensure_ca()
        stale = env / "engagement-guard" / "ca" / "ca.crt"
        stale.write_text("not a certificate\n", encoding="utf-8")
        cert_path, _ = ca.ensure_ca()
        from cryptography import x509

        cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
        cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier)
        assert stale.read_text(encoding="utf-8") != "not a certificate\n"

    @pytest.mark.parametrize(
        "host", ["../../escaped", "..", "a/b", "", "   ", "bad..name", "host:abc"]
    )
    def test_traversal_and_garbage_hosts_rejected(self, env, host):
        ca = _sub("ca")
        with pytest.raises(ValueError):
            ca.host_cert_paths(host)

    @pytest.mark.parametrize(
        "host,expected",
        [
            ("api.example.com", "api.example.com"),
            ("127.0.0.1", "127.0.0.1"),
            ("[::1]", "::1"),
            ("api.example.com:8443", "api.example.com"),
        ],
    )
    def test_valid_hosts_label_inside_hosts_dir(self, env, host, expected):
        ca = _sub("ca")
        cert, key = ca.host_cert_paths(host)
        assert ca._host_label(host) == expected
        assert cert.parent == key.parent == env / "engagement-guard" / "ca" / "hosts"
        assert cert.exists() and key.exists()


# ---------------------------------------------------------------------------
# Scope gate: deny-only acts as a blocklist
# ---------------------------------------------------------------------------


class TestDenyOnlyScope:
    def test_deny_only_blocks_only_denied_hosts(self, env):
        mod = _load_plugin()
        directive = mod._scope_directive(
            ["api.example.com", "billing.example.com"], [], ["billing.example.com"]
        )
        assert directive is not None
        assert directive["action"] == "block"
        assert "billing.example.com" in directive["message"]

    def test_deny_only_passes_undetied_hosts(self, env):
        mod = _load_plugin()
        assert (
            mod._scope_directive(["api.example.com"], [], ["billing.example.com"])
            is None
        )

    def test_allow_list_still_wins(self, env):
        mod = _load_plugin()
        directive = mod._scope_directive(["evil.test"], ["example.com"], [])
        assert directive is not None and "evil.test" in directive["message"]

    def test_no_scope_configured_is_noop(self, env):
        mod = _load_plugin()
        assert mod._scope_directive(["anything.test"], [], []) is None


# ---------------------------------------------------------------------------
# Store: decrypt failure surfaces instead of silently defaulting
# ---------------------------------------------------------------------------


class TestStoreDecryptFailure:
    def test_encrypted_payload_with_wrong_key_raises(self, env):
        store = _sub("store")
        store.configure(encrypt=True)
        path = env / "engagement-guard" / "findings.json"
        store.save_json(path, {"findings": [{"id": 1}]})
        key = env / "engagement-guard" / "store.key"
        key.write_bytes(b"ZmFrZS1rZXktZm9yLWEtZm9yZ290ZW4tc3RvcmUta2V5LWZpbGU=\n")
        with pytest.raises(ValueError, match="could not decrypt"):
            store.load_json(path, {})

    def test_missing_key_raises_not_default(self, env):
        store = _sub("store")
        store.configure(encrypt=True)
        path = env / "engagement-guard" / "graph.json"
        store.save_json(path, {"assets": []})
        (env / "engagement-guard" / "store.key").unlink()
        (env / "engagement-guard" / "store.key").write_bytes(
            importlib.import_module("cryptography.fernet").Fernet.generate_key()
        )
        with pytest.raises(ValueError):
            store.load_json(path, {})

    def test_plaintext_store_still_defaults_when_absent(self, env):
        store = _sub("store")
        store.configure(encrypt=False)
        assert store.load_json(env / "engagement-guard" / "nope.json", {"d": 1}) == {
            "d": 1
        }


# ---------------------------------------------------------------------------
# Replay: tamper and resend
# ---------------------------------------------------------------------------


class _EchoHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _respond(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        payload = json.dumps(
            {
                "path": self.path,
                "method": self.command,
                "body": body.decode(),
                "auth": self.headers.get("X-Auth") or "",
            }
        ).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_GET = do_POST = do_PUT = _respond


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


class TestReplayOverrides:
    def test_replay_tampered_method_body_and_header(self, env, target_server):
        traffic = _sub("traffic")
        original = traffic.record_exchange(
            "GET",
            target_server + "/orig",
            request_headers={"X-Auth": "old"},
            status=200,
        )
        replayed = traffic.replay_exchange(
            original["id"],
            method="POST",
            url=target_server + "/tampered",
            request_headers={"X-Auth": "new"},
            request_body='{"admin":true}',
        )
        assert replayed["status"] == 200
        body = json.loads(replayed["response_body"])
        assert body["method"] == "POST"
        assert body["path"] == "/tampered"
        assert body["body"] == '{"admin":true}'
        assert body["auth"] == "new"
        assert replayed["note"] == f"replay of {original['id']}"

    def test_replay_without_overrides_is_unchanged(self, env, target_server):
        traffic = _sub("traffic")
        recorded = traffic.record_exchange("GET", target_server + "/plain", status=200)
        replayed = traffic.replay_exchange(recorded["id"])
        assert json.loads(replayed["response_body"])["method"] == "GET"
        assert json.loads(replayed["response_body"])["path"] == "/plain"

    def test_replay_bad_url_raises(self, env, target_server):
        traffic = _sub("traffic")
        recorded = traffic.record_exchange("GET", target_server + "/x", status=200)
        with pytest.raises(ValueError):
            traffic.replay_exchange(recorded["id"], url="not-a-url")

    def test_tool_handler_passes_overrides(self, env, target_server):
        rt = _sub("registry_tools")
        traffic = _sub("traffic")
        recorded = traffic.record_exchange("GET", target_server + "/x", status=200)
        out = json.loads(
            rt._handle_traffic_replay(
                {
                    "exchange_id": recorded["id"],
                    "method": "PUT",
                    "request_body": "tampered",
                }
            )
        )
        assert out["success"] is True
        assert json.loads(out["exchange"]["response_body"])["method"] == "PUT"

    def test_tool_handler_reports_bad_override(self, env, target_server):
        rt = _sub("registry_tools")
        traffic = _sub("traffic")
        recorded = traffic.record_exchange("GET", target_server + "/x", status=200)
        out = json.loads(
            rt._handle_traffic_replay({"exchange_id": recorded["id"], "url": "bogus"})
        )
        assert out["success"] is False and "url" in out["error"]


# ---------------------------------------------------------------------------
# Real discovery through PluginManager (plugins/AGENTS.md shape)
# ---------------------------------------------------------------------------


class TestRealDiscovery:
    def _enable(self, home):
        import raphael_agent.raphael_yaml as yaml

        (home / "config.yaml").write_text(
            yaml.safe_dump({"plugins": {"enabled": ["engagement-guard"]}}),
            encoding="utf-8",
        )

    def test_plugin_discovered_enabled_with_tools_and_hook(self, env):
        self._enable(env)
        from raphael_cli import plugins as pmod

        mgr = pmod.PluginManager()
        mgr.discover_and_load()
        loaded = mgr._plugins["engagement-guard"]
        assert loaded.error is None, loaded.error
        assert loaded.enabled is True
        assert loaded.manifest.source == "bundled"
        declared = set(loaded.manifest.provides_tools or ())
        assert declared, "manifest declares no tools"
        assert declared <= set(loaded.tools_registered), sorted(
            declared - set(loaded.tools_registered)
        )
        assert {"pre_tool_call", "transform_tool_result"} <= set(
            loaded.hooks_registered
        )

    def test_scope_hook_fires_through_real_load(self, env, monkeypatch):
        """End-to-end: the loaded plugin's hook blocks an out-of-scope host, passes an in-scope one."""
        import raphael_agent.raphael_yaml as yaml

        (env / "config.yaml").write_text(
            yaml.safe_dump(
                {
                    "plugins": {
                        "enabled": ["engagement-guard"],
                        "entries": {
                            "engagement-guard": {
                                "enabled": True,
                                "settings": {
                                    "scope": {"allow": ["target.example.com"]}
                                },
                            }
                        },
                    }
                }
            ),
            encoding="utf-8",
        )
        from raphael_cli import plugins as pmod

        mgr = pmod.PluginManager()
        mgr.discover_and_load()
        loaded = mgr._plugins["engagement-guard"]
        assert loaded.error is None, loaded.error
        assert "finding_list" in loaded.tools_registered

        results = pmod.invoke_hook(
            "pre_tool_call",
            tool_name="browser_navigate",
            args={"url": "https://target.example.com/x"},
        )
        assert results == [], f"in-scope host blocked: {results}"

        results = pmod.invoke_hook(
            "pre_tool_call",
            tool_name="browser_navigate",
            args={"url": "https://elsewhere.example.org/x"},
        )
        assert results and results[0].get("action") == "block", results
        assert "scope" in results[0].get("message", "").lower(), results[0]
