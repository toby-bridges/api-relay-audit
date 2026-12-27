"""Internal HTTP transport helpers for the modular API client.

This is deliberately an internal facade-preserving extraction: APIClient
still owns format detection, logging, and fallback policy. These helpers
only centralize the low-level httpx/curl request mechanics.
"""

from contextlib import contextmanager
import json
import os
import ssl
import subprocess
import tempfile
from urllib.parse import urlparse

import httpx

from api_relay_audit.error_diagnosis import CompletionResponseError

LOOPBACK_NO_PROXY = "localhost,127.0.0.1,::1"
LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}


def curl_loopback_no_proxy_args(url: str) -> list:
    """Return curl args that keep loopback URLs out of proxy env routing."""
    if urlparse(url).hostname in LOOPBACK_HOSTS:
        return ["--noproxy", LOOPBACK_NO_PROXY]
    return []


def validate_relay_url(url: str) -> None:
    """Do not put secrets in URLs or send credentials over remote HTTP."""
    try:
        parsed = urlparse(url)
        host = parsed.hostname
        # Accessing .port rejects malformed ports.
        _ = parsed.port
    except ValueError:
        raise ValueError("Invalid relay URL") from None
    if (not host or parsed.username is not None or "?" in url or "#" in url
            or "\\" in url or any(ord(c) <= 32 or ord(c) == 127 for c in url)
            or (parsed.scheme != "https" and not (
                parsed.scheme == "http" and host in LOOPBACK_HOSTS))):
        raise ValueError("Use an HTTPS relay URL without credentials, query or fragment. "
                         "Plain HTTP is limited to loopback.")


def curl_args(url: str) -> list:
    # -q must come first to ignore curlrc, including insecure and extra URLs.
    # Treat ranges and braces as literals so only the requested URL is used.
    return ["curl", "-q", "-sS", "--globoff", "--proto", "=http,https",
            *curl_loopback_no_proxy_args(url), "--url", url]


def curl_header_config(headers: dict) -> str:
    """Pass headers through curl config stdin, never through process argv."""
    if any("\r" in str(part) or "\n" in str(part) for pair in headers.items() for part in pair):
        raise ValueError("HTTP header contains a line break")
    return "\n".join(
        f"header = {json.dumps(f'{key}: {value}', ensure_ascii=False)}"
        for key, value in headers.items()
    )


@contextmanager
def curl_body_file(body: bytes):
    """Make a private, short-lived body file while stdin carries headers."""
    path = None
    try:
        with tempfile.NamedTemporaryFile(
            "wb", delete=False, prefix="api-relay-body-", suffix=".bin"
        ) as tmp:
            path = tmp.name
            tmp.write(body)
        yield path
    finally:
        if path is not None:
            try:
                os.unlink(path)
            except OSError:
                pass


def _check_event_stream(url, text, content_type="", status=None):
    # A curl JSON POST only exposes the body. Inspect the first bounded SSE
    # fields after a JSON decode failure. Never copy event data to the report.
    prefix = text[:2048].lstrip("\ufeff \t\r\n")
    fields = [line for line in prefix.splitlines() if line and not line.startswith(":")]
    if (content_type.split(";", 1)[0].strip().lower() == "text/event-stream"
            or (fields and fields[0].startswith(("event:", "data:", "id:", "retry:"))
                and any(line.startswith("data:") for line in fields))):
        raise CompletionResponseError(
            "Unexpected SSE response to a non-streaming request", url, status=status)


def curl_post_json(url: str, headers: dict, body: dict, timeout: int,
                   subprocess_module=subprocess) -> dict:
    """POST JSON through curl while keeping headers out of argv.

    Headers are passed through ``--config -`` so credentials do not show up
    in process listings. The JSON body is written to a short-lived file and
    sent via ``--data-binary @file`` so very large prompts do not hit Windows'
    32 KB command-line limit.
    """
    body_path = None
    try:
        with tempfile.NamedTemporaryFile(
            "w", encoding="utf-8", delete=False, prefix="api-relay-body-", suffix=".json"
        ) as tmp:
            json.dump(body, tmp)
            body_path = tmp.name

        cmd = [*curl_args(url), "-X", "POST",
               "--max-time", str(timeout), "--config", "-", "--data-binary", f"@{body_path}"]
        config = curl_header_config(headers)
        r = subprocess_module.run(cmd, capture_output=True, text=True, input=config,
                                  timeout=timeout + 10)
    finally:
        if body_path:
            try:
                os.unlink(body_path)
            except OSError:
                pass

    if r.returncode == 60:
        raise ssl.SSLCertVerificationError("TLS certificate verification failed")
    if r.returncode != 0:
        raise RuntimeError(f"curl failed: {r.stderr[:200]}")
    try:
        return json.loads(r.stdout)
    except json.JSONDecodeError:
        _check_event_stream(url, r.stdout)
        raise


def httpx_post_json(url: str, headers: dict, body: dict, timeout: int,
                    httpx_module=httpx) -> dict:
    """POST JSON through httpx and preserve the existing error shape."""
    r = httpx_module.post(url, headers=headers, json=body, timeout=timeout)
    if r.status_code != 200:
        return {"_http_error": f"HTTP {r.status_code}: {r.text[:200]}"}
    try:
        return r.json()
    except ValueError:
        _check_event_stream(url, r.text, r.headers.get("content-type", ""), r.status_code)
        raise


def curl_get_json_data(url: str, headers: dict, timeout: int = 15,
                       subprocess_module=subprocess) -> list:
    """GET JSON through curl and return the top-level ``data`` list."""
    cmd = [*curl_args(url),
           "--max-time", str(timeout), "--config", "-"]
    config = curl_header_config(headers)
    r = subprocess_module.run(cmd, capture_output=True, text=True, input=config,
                              timeout=timeout + 10)
    if r.returncode != 0:
        return []
    return json.loads(r.stdout).get("data", [])


def httpx_get_json_data(url: str, headers: dict, timeout: int = 15,
                        httpx_module=httpx):
    """GET JSON through httpx.

    Returns ``(status_code, data, text, headers)`` so APIClient can keep
    its transparent-log behavior unchanged.
    """
    r = httpx_module.get(url, headers=headers, timeout=timeout)
    data = r.json().get("data", []) if r.status_code == 200 else []
    return r.status_code, data, r.text, dict(r.headers)


def httpx_raw_request(method: str, url: str, headers: dict, body: bytes,
                      content_type: str, timeout: int,
                      httpx_module=httpx) -> dict:
    """Raw request through httpx, preserving body and headers."""
    r = httpx_module.request(
        method=method,
        url=url,
        headers={**headers, "content-type": content_type},
        content=body,
        timeout=timeout,
    )
    return {
        "status": r.status_code,
        "headers": dict(r.headers),
        "body": r.text,
        "error": None,
    }


def curl_raw_request(method: str, url: str, headers: dict, body: bytes,
                     content_type: str, timeout: int, parser,
                     subprocess_module=subprocess) -> dict:
    """Raw request through curl and parse ``curl -i`` output with ``parser``."""
    all_headers = {**headers, "content-type": content_type}
    try:
        with curl_body_file(body) as body_path:
            cmd = [*curl_args(url), "-i", "-X", method,
                   "--max-time", str(timeout), "--config", "-",
                   "--data-binary", f"@{body_path}"]
            r = subprocess_module.run(
                cmd, capture_output=True, input=curl_header_config(all_headers).encode("utf-8"),
                timeout=timeout + 10,
            )
        if r.returncode != 0:
            err = r.stderr.decode("utf-8", errors="replace")[:200]
            return {"status": 0, "headers": {}, "body": "",
                    "error": f"curl failed: {err}"}
        output = r.stdout.decode("utf-8", errors="replace")
        return parser(output)
    except Exception as e:
        return {"status": 0, "headers": {}, "body": "", "error": str(e)}
