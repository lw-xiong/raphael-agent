"""Recording traffic store, replay and plain-HTTP recording proxy for engagement-guard.

Keeps the captured request/response that justifies a finding. An exchange is stored with the exact
request method, URL, headers and body and the response status, headers and body; bodies are capped
at 256 KiB like ARTEX's capture extension. ``replay_exchange`` re-issues the recorded request and
records the new exchange. ``RecordingProxy`` is a small opt-in HTTP forward proxy that records every
plain-HTTP exchange it forwards and mints per-host certificates from a local recording CA to
intercept HTTPS ``CONNECT`` traffic (the CA is created under ``<raphael home>/engagement-guard/ca``;
trust ``ca.crt`` on the client to capture TLS). ``import_har``/``export_har`` move exchanges to and
from browser HAR files.

State lives at ``<raphael home>/engagement-guard/traffic.json`` (atomic replace, process lock).
"""

from __future__ import annotations

import base64
import http.client
import json
import os
import ssl
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Optional
from urllib.parse import urlparse

from raphael_constants import get_raphael_home

from . import ca, store

MAX_BODY_BYTES = 256 * 1024
_LOCK = threading.Lock()
_HOP_HEADERS = frozenset(
    {
        "host",
        "content-length",
        "connection",
        "proxy-connection",
        "keep-alive",
        "transfer-encoding",
        "upgrade",
        "te",
        "trailer",
        "proxy-authenticate",
        "proxy-authorization",
        "accept-encoding",
    }
)


def _path():
    return get_raphael_home() / "engagement-guard" / "traffic.json"


def _load() -> dict[str, Any]:
    data = store.load_json(_path(), None)
    if not isinstance(data, dict) or not isinstance(data.get("exchanges"), list):
        return {"exchanges": [], "next": 1}
    data.setdefault("next", len(data["exchanges"]) + 1)
    return data


def _save(data: dict[str, Any]) -> None:
    store.save_json(_path(), data)


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _clip(value: Any) -> tuple[Any, bool]:
    """Text body clipped to MAX_BODY_BYTES; returns (text, was_truncated)."""
    if value is None:
        return "", False
    if isinstance(value, bytes):
        value = value.decode("utf-8", errors="replace")
    if not isinstance(value, str):
        value = str(value)
    raw = value.encode("utf-8", errors="replace")
    if len(raw) <= MAX_BODY_BYTES:
        return value, False
    return raw[:MAX_BODY_BYTES].decode("utf-8", errors="ignore"), True


def _headers_dict(value: Any) -> dict[str, str]:
    if isinstance(value, dict):
        return {str(k): str(v) for k, v in value.items()}
    return {}


def record_exchange(
    method: str,
    url: str,
    *,
    request_headers: Optional[dict[str, str]] = None,
    request_body: Any = "",
    status: int = 0,
    response_headers: Optional[dict[str, str]] = None,
    response_body: Any = "",
    note: str = "",
) -> dict[str, Any]:
    if not isinstance(url, str) or not urlparse(url).hostname:
        raise ValueError("a valid absolute url is required")
    req_body, req_trunc = _clip(request_body)
    resp_body, resp_trunc = _clip(response_body)
    with _LOCK:
        data = _load()
        eid = f"T-{int(data.get('next', 1))}"
        data["next"] = int(data["next"]) + 1
        exchange = {
            "id": eid,
            "at": _now_iso(),
            "method": (method or "GET").upper(),
            "url": url,
            "request_headers": _headers_dict(request_headers),
            "request_body": req_body,
            "request_truncated": req_trunc,
            "status": int(status) if str(status).isdigit() else 0,
            "response_headers": _headers_dict(response_headers),
            "response_body": resp_body,
            "response_truncated": resp_trunc,
            "note": note if isinstance(note, str) else "",
        }
        data["exchanges"].append(exchange)
        _save(data)
        return exchange


def list_exchanges(host: str = "", limit: int = 50) -> list[dict[str, Any]]:
    with _LOCK:
        exchanges = _load()["exchanges"]
    if host:
        needle = host.lower()
        exchanges = [
            e
            for e in exchanges
            if (urlparse(e.get("url", "")).hostname or "").lower() == needle
        ]
    out = []
    for e in exchanges:
        item = {k: e.get(k) for k in ("id", "at", "method", "url", "status", "note")}
        item["request_body_bytes"] = len((e.get("request_body") or "").encode("utf-8"))
        item["response_body_bytes"] = len(
            (e.get("response_body") or "").encode("utf-8")
        )
        out.append(item)
    return out[: max(int(limit), 0)] if limit is not None else out


def get_exchange(exchange_id: str) -> dict[str, Any]:
    with _LOCK:
        for exchange in _load()["exchanges"]:
            if exchange.get("id") == exchange_id:
                return exchange
    raise ValueError(f"unknown exchange {exchange_id!r}")


def _forward_headers(headers: Any) -> dict[str, str]:
    out = {}
    for key, value in _headers_dict(headers).items():
        if key.lower() not in _HOP_HEADERS:
            out[key] = value
    return out


def _tls_context() -> ssl.SSLContext:
    """Client TLS context: system roots plus the local recording CA when one exists."""
    ctx = ssl.create_default_context()
    if ca.AVAILABLE and ca.ca_cert_path().exists():
        try:
            ctx.load_verify_locations(cafile=str(ca.ca_cert_path()))
        except Exception:
            pass
    return ctx


def _do_request(
    method: str, url: str, headers: Any, body: Any, timeout: float = 30.0
) -> dict[str, Any]:
    """Send one HTTP request with no system proxy; returns status, headers, body (bytes)."""
    data = None
    if body:
        data = body if isinstance(body, bytes) else str(body).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        method=(method or "GET").upper(),
        headers=_forward_headers(headers),
    )
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=_tls_context()),
    )
    try:
        with opener.open(req, timeout=timeout) as resp:
            return {
                "status": resp.status,
                "headers": dict(resp.headers.items()),
                "body": resp.read(MAX_BODY_BYTES + 1),
            }
    except urllib.error.HTTPError as err:
        return {
            "status": err.code,
            "headers": dict(err.headers.items()) if err.headers else {},
            "body": err.read(MAX_BODY_BYTES + 1) if err.fp else b"",
        }


def replay_exchange(
    exchange_id: str,
    timeout: float = 30.0,
    *,
    method: Optional[str] = None,
    url: Optional[str] = None,
    request_headers: Optional[dict[str, str]] = None,
    request_body: Optional[Any] = None,
) -> dict[str, Any]:
    """Re-issue a recorded request and record the response.

    ``method`` / ``url`` / ``request_headers`` / ``request_body`` override the stored values, so a
    captured exchange can be tampered with and resent; headers merge over the recorded ones.
    """
    original = get_exchange(exchange_id)
    use_method = (method or original["method"] or "GET").upper()
    use_url = url if url is not None else original["url"]
    if not isinstance(use_url, str) or not urlparse(use_url).hostname:
        raise ValueError("a valid absolute url is required")
    headers = _headers_dict(original.get("request_headers"))
    headers.update(_headers_dict(request_headers))
    body = original.get("request_body") if request_body is None else request_body
    result = _do_request(use_method, use_url, headers, body, timeout)
    return record_exchange(
        use_method,
        use_url,
        request_headers=headers,
        request_body=body,
        status=result["status"],
        response_headers=result["headers"],
        response_body=result["body"],
        note=f"replay of {exchange_id}",
    )


def _read_http_request(rfile: Any) -> Optional[tuple[str, str, dict[str, str], bytes]]:
    """Parse one request from a file-like stream; None on clean close."""
    line = rfile.readline(65536)
    if not line:
        return None
    parts = line.decode("latin1").strip().split(" ")
    if len(parts) < 2:
        return None
    method, path = parts[0].upper(), parts[1]
    headers: dict[str, str] = {}
    while True:
        hline = rfile.readline(65536)
        if not hline or hline in (b"\r\n", b"\n"):
            break
        if b":" in hline:
            key, value = hline.decode("latin1").split(":", 1)
            headers[key.strip()] = value.strip()
    try:
        length = int(headers.get("Content-Length") or 0)
    except ValueError:
        length = 0
    body = rfile.read(length) if length > 0 else b""
    return method, path, headers, body


def _response_bytes(status: int, headers: dict[str, str], body: bytes) -> bytes:
    reason = http.client.responses.get(status, "OK")
    lines = [f"HTTP/1.1 {status} {reason}"]
    for key, value in headers.items():
        low = key.lower()
        if low in _HOP_HEADERS or low == "content-encoding":
            continue
        lines.append(f"{key}: {value}")
    lines += [f"Content-Length: {len(body)}", "Connection: close", "", ""]
    return "\r\n".join(lines).encode("latin1") + body


class _ProxyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args: Any) -> None:  # quiet
        pass

    def _handle_connect(self) -> None:
        if not ca.AVAILABLE:
            self._send_plain(
                501,
                b"TLS capture needs the cryptography package; plain HTTP capture works.",
            )
            return
        target = self.path
        host, sep, port_text = target.rpartition(":")
        if not sep:
            host, port_text = target, "443"
        try:
            port = int(port_text)
        except ValueError:
            self._send_plain(400, b"invalid CONNECT target")
            return
        ctx = ca.server_ssl_context(host)
        if ctx is None:
            self._send_plain(
                501, b"could not mint a certificate for the CONNECT target"
            )
            return
        self.wfile.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        self.wfile.flush()
        try:
            conn = ctx.wrap_socket(self.connection, server_side=True)
        except Exception:
            return
        rfile = conn.makefile("rb")
        try:
            req = _read_http_request(rfile)
            if req is None:
                return
            method, path, headers, body = req
            url = f"https://{host}{'' if port == 443 else f':{port}'}{path}"
            try:
                result = _do_request(method, url, headers, body)
            except Exception as err:
                result = {
                    "status": 502,
                    "headers": {},
                    "body": f"proxy upstream error: {err}".encode(),
                }
            record_exchange(
                method,
                url,
                request_headers=headers,
                request_body=body,
                status=result["status"],
                response_headers=result["headers"],
                response_body=result["body"],
                note="tls proxy capture",
            )
            conn.sendall(
                _response_bytes(result["status"], result["headers"], result["body"])
            )
        finally:
            try:
                rfile.close()
            finally:
                conn.close()

    def _send_plain(self, status: int, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_CONNECT(self) -> None:
        self._handle_connect()

    def _handle(self) -> None:
        url = self.path
        if not url.lower().startswith("http://"):
            self._send_plain(400, b"absolute http:// URL required")
            return
        length = int(self.headers.get("Content-Length") or 0)
        req_body = self.rfile.read(length) if length > 0 else b""
        req_headers = dict(self.headers.items())
        try:
            result = _do_request(self.command, url, req_headers, req_body)
        except Exception as err:  # upstream down: record the failure too
            result = {
                "status": 502,
                "headers": {},
                "body": f"proxy upstream error: {err}".encode(),
            }
        record_exchange(
            self.command,
            url,
            request_headers=req_headers,
            request_body=req_body,
            status=result["status"],
            response_headers=result["headers"],
            response_body=result["body"],
            note="proxy capture",
        )
        body = result["body"]
        self.send_response(result["status"])
        for key, value in result["headers"].items():
            if key.lower() in _HOP_HEADERS or key.lower() == "content-encoding":
                continue
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = _handle


def _har_headers(value: Any) -> dict[str, str]:
    """HAR headers may be a name/value list or a plain dict."""
    if isinstance(value, dict):
        return {str(k): str(v) for k, v in value.items()}
    if isinstance(value, list):
        return {
            str(h["name"]): str(h.get("value", ""))
            for h in value
            if isinstance(h, dict) and h.get("name")
        }
    return {}


def import_har(har: Any) -> list[dict[str, Any]]:
    """Import a HAR 1.2 document (dict or JSON string) as recorded exchanges."""
    if isinstance(har, str):
        try:
            har = json.loads(har)
        except ValueError as err:
            raise ValueError(f"invalid HAR JSON: {err}") from err
    log = har.get("log") if isinstance(har, dict) else None
    entries = log.get("entries") if isinstance(log, dict) else None
    if not isinstance(entries, list):
        raise ValueError("HAR must contain log.entries")
    created: list[dict[str, Any]] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        request = entry.get("request") or {}
        response = entry.get("response") or {}
        url = request.get("url")
        if not isinstance(url, str) or not url:
            continue
        req_headers = _har_headers(request.get("headers"))
        resp_headers = _har_headers(response.get("headers"))
        post = request.get("postData") or {}
        content = response.get("content") or {}
        resp_body = content.get("text", "")
        if content.get("encoding") == "base64" and isinstance(resp_body, str):
            try:
                resp_body = base64.b64decode(resp_body).decode(
                    "utf-8", errors="replace"
                )
            except Exception:
                pass
        created.append(
            record_exchange(
                str(request.get("method", "GET")),
                url,
                request_headers=req_headers,
                request_body=post.get("text", ""),
                status=response.get("status", 0),
                response_headers=resp_headers,
                response_body=resp_body,
                note="har import",
            )
        )
    return created


def export_har() -> dict[str, Any]:
    """Export the traffic store as a minimal HAR 1.2 document."""
    with _LOCK:
        exchanges = list(_load()["exchanges"])
    entries = []
    for ex in exchanges:
        entries.append(
            {
                "startedDateTime": ex.get("at", ""),
                "request": {
                    "method": ex.get("method", "GET"),
                    "url": ex.get("url", ""),
                    "headers": [
                        {"name": k, "value": v}
                        for k, v in (ex.get("request_headers") or {}).items()
                    ],
                    "postData": {"text": ex.get("request_body", "")},
                },
                "response": {
                    "status": ex.get("status", 0),
                    "headers": [
                        {"name": k, "value": v}
                        for k, v in (ex.get("response_headers") or {}).items()
                    ],
                    "content": {
                        "text": ex.get("response_body", ""),
                        "mimeType": "text/plain",
                    },
                },
                "comment": ex.get("note", ""),
            }
        )
    return {
        "log": {
            "version": "1.2",
            "creator": {"name": "engagement-guard"},
            "entries": entries,
        }
    }


class RecordingProxy:
    """Plain-HTTP forward proxy that records every forwarded exchange into the traffic store."""

    def __init__(self, host: str = "127.0.0.1", port: int = 8788):
        self.httpd = ThreadingHTTPServer((host, port), _ProxyHandler)
        self.httpd.daemon_threads = True
        self.host, self.port = self.httpd.server_address[:2]
        self._thread: Optional[threading.Thread] = None

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def start(self) -> None:
        self._thread = threading.Thread(
            target=self.httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5)
