"""Compare direct and Magpie connectivity to one local Messages fixture on macOS."""

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import http.client
import json
import os
from pathlib import Path
import plistlib
import socket
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit


HERE = Path(__file__).resolve().parent
RELEASE = "75bdac000051871c9f088a3be58e6f17a8854ffb"
ENGINE_SHA = "fd99409bf745090a26bb4616fd33fbe0d873de08cfe077df413b2b93845f151d"
MAGPIE = Path("/Applications/Magpie.app/Contents/MacOS/magpie")
MODEL = "claude-fixture"
ROUTE = "fixture/" + MODEL
TOKEN = "local-public-fixture-value"
MARKER = "magpie-fixture-ok"
MESSAGES = "/v1/messages"
CHAT = "/v1/chat/completions"
NETWORK = (
    '(version 1)(allow default)(deny network-outbound)'
    '(allow network-outbound (remote ip "localhost:{upstream}") (remote ip "localhost:{gateway}"))'
)


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


@contextmanager
def service(command, home, env, logfile):
    with logfile.open("w") as log:
        proc = subprocess.Popen(command, cwd=home, env=env, stdout=log, stderr=subprocess.DEVNULL)
        try:
            yield proc
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def wait_ready(proc, name, check):
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"{name} exited during startup (exit {proc.returncode})")
        try:
            result = check()
            if result:
                return result
        except (ConnectionError, TimeoutError):
            pass
        time.sleep(0.05)
    raise TimeoutError(f"{name} did not become ready within 15 seconds")


def get_json(port, path):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
    try:
        conn.request("GET", path, headers={"Authorization": "Bearer " + TOKEN})
        response = conn.getresponse()
        require(response.status == 200, f"Magpie {path} returned HTTP {response.status}")
        return json.load(response)
    finally:
        conn.close()


def configure(command, home, env, upstream):
    def cli(*args):
        result = subprocess.run([*command, *args], cwd=home, env=env, text=True,
                                capture_output=True, timeout=20)
        if result.returncode:
            detail = result.stderr.strip().replace(TOKEN, "[fixture]")[:300]
            raise RuntimeError(f"Magpie {' '.join(args[:2])} failed ({result.returncode}): {detail}")
        return result.stdout.strip()

    cli("provider", "add", "fixture", f"anthropic={upstream}", "key=" + TOKEN, "models=" + MODEL,
        "list=off", "stream=off", "errors=pass", "patience=off")
    cli("provider", "fallback", "fixture", "none")
    config = json.loads((home / ".config/magpie/providers.json").read_bytes())
    provider, = config["providers"]
    expected = {
        "id": "fixture", "anthropic": upstream, "models": [MODEL],
        "listOff": True, "streamOff": True, "passErrors": True, "patience": -1,
    }
    actual = {key: provider.get(key) for key in expected}
    require(actual == expected and not provider.get("fallback"), "Unexpected fixture provider settings")
    groups = cli("groups")
    plugins = json.loads(cli("plugin", "--json"))
    default_fallback = json.loads(cli("settings", "get", "fallback", "--json"))
    masking = json.loads(cli("settings", "get", "redact", "--json"))
    require("no routing groups" in groups and plugins == [], "Expected an empty routing group and plugin list")
    require(not default_fallback and masking is False, "Expected global fallback and masking to be off")
    return {
        "provider": actual,
        "fallback": cli("provider", "fallback", "fixture"),
        "groups": groups,
        "plugins": plugins,
        "global_fallback": default_fallback,
        "privacy_masking": masking,
    }


def audit(label, url, model, script, logfile, out, env):
    # The two calls run sequentially. The fixture flushes a receipt before every response.
    prior = logfile.read_bytes()
    report = out / f"{label}-report.json"
    run = subprocess.run(
        [sys.executable, str(script), "--key-env", "RELAY_FIXTURE_TOKEN", "--url", url,
         "--model", model, "--connectivity", "--format", "json", "--timeout", "8",
         "--output", str(report)],
        env=env, cwd=script.parent, capture_output=True, text=True, timeout=35,
    )
    after = logfile.read_bytes()
    require(after.startswith(prior), "The upstream log changed during the run")
    delta = after[len(prior):]
    (out / f"{label}-upstream.jsonl").write_bytes(delta)
    require(run.returncode == 0 and report.is_file(), f"{label}: CLI exit {run.returncode}. Check {out}")
    raw = report.read_text(encoding="utf-8")
    data = json.loads(raw)
    require(data["report_type"] == "connectivity" and data["risk_level"] is None
            and data["coverage"] is None, f"{label}: unexpected report type or rating")
    require(data["target"] == url and data["model"] == model and TOKEN not in raw,
            f"{label}: wrong target, model or exposed fixture credential")
    return data["connectivity"], [json.loads(line) for line in delta.splitlines()]


def check(label, result, port, verdict, upstream_endpoints, statuses, first):
    report, rows = result
    probes = report["probes"]
    require(len(rows) == len(probes) == 2, f"{label}: expected two probes and two receipts")
    require(report["verdict"] == verdict, f"{label}: unexpected verdict {report['verdict']}")
    for index, (probe, row) in enumerate(zip(probes, rows)):
        number = first + index
        status = statuses[index]
        require(probe["endpoint"] == (MESSAGES, CHAT)[index] and probe["status"] == status
                and probe["success"] == (status == 200), f"{label}: unexpected client result for #{number}")
        require(probe["text_preview"] == (MARKER if status == 200 else ""),
                f"{label}: unexpected response text for #{number}")
        require(row["request_no"] == number and row["upstream_port"] == port and row["method"] == "POST"
                and row["endpoint"] == upstream_endpoints[index] and row["status"] == status,
                f"{label}: unexpected upstream request or status for #{number}")
        require(row["model"] == MODEL and row["exact_text"] and row["no_added_instructions"]
                and not row["stream_requested"], f"{label}: check model, content or stream mode for #{number}")


def compare(out):
    require(sys.version_info >= (3, 10), "Use Python 3.10 or later for the pinned audit script")
    require(MAGPIE.is_file(), f"Install Magpie at {MAGPIE.parents[2]}")
    require(Path("/usr/bin/sandbox-exec").is_file(), "This example needs macOS sandbox-exec")
    require(not out.exists(), f"Use a new output directory. Already exists: {out}")
    with tempfile.TemporaryDirectory(prefix="magpie-pair-") as scratch:
        home = Path(scratch)
        env = {
            "HOME": scratch, "PATH": os.defpath, "XDG_CONFIG_HOME": str(home / ".config"),
            "XDG_CACHE_HOME": str(home / ".cache"), "TMPDIR": scratch, "MAGPIE_NO_ACCOUNTS": "1",
            "DO_NOT_TRACK": "1", "RELAY_FIXTURE_TOKEN": TOKEN, "NO_PROXY": "127.0.0.1", "no_proxy": "127.0.0.1",
        }
        script = home / "audit.py"
        source = subprocess.run(["git", "show", RELEASE + ":audit.py"], cwd=HERE, capture_output=True)
        require(source.returncode == 0, "Missing v2.5.0 history. Run git fetch origin tag v2.5.0 in the checkout")
        script.write_bytes(source.stdout)
        require(sha256(script) == ENGINE_SHA, "Unexpected v2.5.0 audit.py digest")
        out.mkdir(parents=True)
        fixture = HERE / "mock_upstream.py"
        logfile = home / "upstream.log"
        with service([sys.executable, "-u", str(fixture)], home, env, logfile) as upstream:
            url = wait_ready(upstream, "fixture", lambda: logfile.read_text().strip())
            port = urlsplit(url).port
            require(url == f"http://127.0.0.1:{port}" and port, "Unexpected upstream address")
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                gateway_port = sock.getsockname()[1]
            env["MAGPIE_ADDR"] = f"127.0.0.1:{gateway_port}"
            gateway_url = "http://" + env["MAGPIE_ADDR"]
            network = NETWORK.format(upstream=port, gateway=gateway_port)
            command = ["/usr/bin/sandbox-exec", "-p", network, str(MAGPIE)]
            settings = configure(command, home, env, url)
            info = plistlib.loads((MAGPIE.parents[1] / "Info.plist").read_bytes())
            version = info["CFBundleShortVersionString"]
            with service([*command, "serve"], home, env, home / "gateway.log") as gateway:
                hello = wait_ready(gateway, "Magpie", lambda: get_json(gateway_port, "/api/hello"))
                require(hello["name"] == "magpie" and hello["version"].lstrip("v") == version,
                        "Gateway version differs from the installed app")
                ids = [item["id"] for item in get_json(gateway_port, "/v1/models")["data"]]
                require(ids == [ROUTE], f"Expected only {ROUTE} in the gateway catalog")
                write_json(out / "route.json", {
                    "started_at": datetime.now(timezone.utc).isoformat(), "magpie_version": version,
                    "release_commit": RELEASE, "engine_sha256": ENGINE_SHA,
                    "fixture_sha256": sha256(fixture), "runner_sha256": sha256(Path(__file__)),
                    "gateway": gateway_url, "upstream": url, "upstream_pid": upstream.pid,
                    "route": ROUTE, "catalog_ids": ids, "network_profile": network, **settings,
                })
                direct = audit("direct", url, MODEL, script, logfile, out, env)
                routed = audit("magpie", gateway_url, ROUTE, script, logfile, out, env)

    check("direct", direct, port, "WARNING", [MESSAGES, CHAT], [200, 404], 1)
    check("magpie", routed, port, "OK", [MESSAGES, MESSAGES], [200, 200], 3)
    files = ["direct-report.json", "direct-upstream.jsonl", "magpie-report.json", "magpie-upstream.jsonl", "route.json"]
    write_json(out / "verification.json", {
        "result": "PASS", "probe_count": 4, "upstream_post_count": 4,
        "direct_verdict": direct[0]["verdict"], "magpie_verdict": routed[0]["verdict"],
        "sha256": {name: sha256(out / name) for name in files},
    })
    print(f"PASS: direct WARNING (200/404), Magpie OK (200/200). Four matching receipts in {out}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="new directory for reports, receipts and configuration")
    try:
        compare(parser.parse_args().output.resolve())
    except (RuntimeError, OSError, subprocess.TimeoutExpired) as error:
        sys.exit(f"Comparison failed: {error}")
