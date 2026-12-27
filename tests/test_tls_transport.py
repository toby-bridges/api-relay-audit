"""Exercise HTTPS against a loopback server with ephemeral test keys only."""
import importlib.util
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import shutil
import ssl
import subprocess
import threading

import pytest

from api_relay_audit.client import APIClient

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def standalone():
    spec = importlib.util.spec_from_file_location("standalone_tls", ROOT / "audit.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def relay(tmp_path_factory):
    if not shutil.which("openssl") or not shutil.which("curl"):
        pytest.skip("loopback HTTPS checks need openssl and curl")
    folder = tmp_path_factory.mktemp("local_tls")
    cert = folder / "cert.pem"
    key = folder / "key.pem"
    config = folder / "openssl.cnf"
    config.write_text(
        "[req]\ndistinguished_name=dn\nx509_extensions=extensions\nprompt=no\n"
        "[dn]\nCN=127.0.0.1\n[extensions]\nsubjectAltName=IP:127.0.0.1\n"
        "basicConstraints=critical,CA:TRUE\n"
    )
    subprocess.run(["openssl", "req", "-newkey", "rsa:2048", "-x509", "-nodes",
                    "-days", "1", "-config", str(config), "-keyout", str(key),
                    "-out", str(cert)], check=True, capture_output=True)
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_GET(self):
            seen.append((self.path, self.headers.get("Authorization") or self.headers.get("x-api-key")))
            self.rfile.read(int(self.headers.get("Content-Length", 0)))
            body = json.dumps({
                "data": [{"id": "fixture"}],
                "content": [{"type": "text", "text": "ok"}],
                "usage": {},
            }).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            # Do not rely on TLS EOF to delimit a successful HTTP response.
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        do_POST = do_GET

    server = HTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_port, cert, seen
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


@pytest.mark.parametrize("transport", ["httpx", "curl", "standalone"])
@pytest.mark.parametrize("case", ["unknown_ca", "wrong_host", "trusted"])
def test_https_trust_boundary(relay, standalone, transport, case, tmp_path, monkeypatch):
    port, cert, seen = relay
    seen.clear()
    # Even a user-level curl config must not disable the application's checks.
    (tmp_path / ".curlrc").write_text("insecure\n")
    monkeypatch.setenv("CURL_HOME", str(tmp_path))
    monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
    monkeypatch.setenv("no_proxy", "127.0.0.1,localhost")
    for var in ("SSL_CERT_FILE", "CURL_CA_BUNDLE", "SSL_CERT_DIR"):
        monkeypatch.delenv(var, raising=False)
    if case != "unknown_ca":
        monkeypatch.setenv("SSL_CERT_FILE", str(cert))
        monkeypatch.setenv("CURL_CA_BUNDLE", str(cert))
    host = "localhost" if case == "wrong_host" else "127.0.0.1"
    base = f"https://{host}:{port}"
    cls = standalone.APIClient if transport == "standalone" else APIClient
    client = cls(base, "fixture-only", "test", timeout=4, verbose=False)
    if transport == "curl":
        client._use_curl = True
    headers = {"x-api-key": "fixture-only"}
    result = client.call([{"role": "user", "content": "hi"}])
    models = client.get_models()
    raw = client.raw_request("POST", "/v1/messages", headers, b"{}", timeout=4)
    stream = client.stream_call([{"role": "user", "content": "hi"}], timeout=4)
    if case == "trusted":
        assert result.get("text") == "ok", (result, raw.get("error"))
    if transport == "standalone":
        status, *_ = standalone.httpx_get_json_data(base + "/models", headers, timeout=4)
        assert status == (200 if case == "trusted" else 0)
    if case == "trusted":
        assert models == [{"id": "fixture"}]
        assert raw["status"] == 200
        assert len(seen) == (5 if transport == "standalone" else 4)
        assert all("fixture-only" in auth for _, auth in seen)
    else:
        assert not seen, "TLS verification must happen before any HTTP request"
        assert result["diagnosis"]["category"] == "tls"
        assert not models and raw["status"] == 0 and stream.transport_error
        if transport == "httpx":
            assert not client._use_curl


@pytest.mark.parametrize("url", ["http://relay.example.com", "https://user:pass@relay.example.com",
                                 "file:///private", "https://relay.example.com/?key=secret"])
def test_reject_unsafe_relay_before_network(standalone, url):
    for cls in (APIClient, standalone.APIClient):
        with pytest.raises(ValueError) as error:
            cls(url, "fixture-only", "test")
        assert "secret" not in str(error.value)
