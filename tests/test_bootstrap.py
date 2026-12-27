"""Run the exact single-file Skill recipes against a local release fixture."""

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
BASE = json.loads((ROOT / "release-manifest.json").read_bytes())


@pytest.fixture
def client(tmp_path):
    # Stub transport only. Signature checks and the cache are real.
    curl = tmp_path / "curl"
    curl.write_text("""#!/bin/sh
for url do :; done
case "$url" in
    https://github.com/toby-bridges/api-relay-audit/releases/*) cat "$HOME/${url##*/}" ;;
    https://raw.githubusercontent.com/toby-bridges/api-relay-audit/v*/audit.py) cat "$HOME/audit.py" ;;
    *) exit 1 ;;
esac
""")
    curl.chmod(0o700)
    env = dict(os.environ, HOME=str(tmp_path), PATH=str(tmp_path) + os.pathsep + os.environ["PATH"],
               API_RELAY_AUDIT_SIGNERS=str(tmp_path / "allowed_signers"))

    def run(*args, ok=True):
        result = subprocess.run([sys.executable, "-I", str(ROOT / "scripts/bootstrap.py"), *args],
                                env=env, capture_output=True, text=True)
        assert (result.returncode == 0) == ok, result.stderr
        if not ok:
            assert not result.stdout
            return result.stderr
        return result.stdout.strip()

    return run


@pytest.mark.skipif(not shutil.which("ssh-keygen"), reason="OpenSSH needed for signed update test")
def test_signed_update_and_recovery(client, tmp_path):
    key = tmp_path / "fixture"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
    (tmp_path / "allowed_signers").write_text("api-relay-audit " + key.with_suffix(".pub").read_text())
    manifest = tmp_path / "release-manifest.json"
    payload = b"raise SystemExit('never execute during bootstrap')"
    engine = tmp_path / "audit.py"
    engine.write_bytes(payload)

    def publish(release, **changes):
        candidate = dict(BASE, release=release, engine={"sha256": hashlib.sha256(payload).hexdigest()})
        candidate.update(changes)
        manifest.write_text(json.dumps(candidate))
        Path(str(manifest) + ".sig").unlink(missing_ok=True)
        subprocess.run(["ssh-keygen", "-Y", "sign", "-f", str(key),
                        "-n", "api-relay-audit-release", str(manifest)], check=True)

    publish("99.1.0")
    info = json.loads(client("--check-updates"))
    assert info == {"current": BASE["release"], "available": "99.1.0"}
    assert not list(tmp_path.rglob("*.signed"))
    pinned = Path(client("--pin", "99.1.0"))
    manifest.unlink()
    engine.unlink()
    assert Path(client("--pin", "99.1.0")) == pinned
    assert not list(tmp_path.rglob("*.signed"))
    publish("99.1.0", engine={"sha256": "1" * 64})
    assert "changed release digest" in client("--update", ok=False)
    publish("99.1.0")
    assert json.loads(client("--check-updates"))["current"] == BASE["release"]
    cached = Path(client("--update"))
    assert cached.read_bytes() == payload
    assert Path(client()) == cached
    assert Path(client("--pin", "99.1.0")) == cached
    publish("99.0.0")
    assert "Rollback" in client("--update", ok=False)
    publish("99.2.0", report_schema=2)
    assert "Incompatible" in client("--update", ok=False)
    publish("99.2.0", min_bootstrap="99.0.0")
    assert "Incompatible" in client("--update", ok=False)
    publish("99.2.0")
    manifest.write_bytes(manifest.read_bytes() + b" ")
    client("--update", ok=False)
    manifest.unlink()
    client("--update", ok=False)
    assert Path(client()) == cached
    cached.write_bytes(b"tampered")
    assert "SHA-256 mismatch" in client(ok=False)


def test_pinned_engine_rejects_wrong_bytes(client, tmp_path):
    (tmp_path / "audit.py").write_bytes(b"untrusted")
    assert "SHA-256 mismatch" in client("--pin", BASE["release"], ok=False)
    assert not list((tmp_path / ".cache").rglob("*.py"))


def test_single_file_skills_resolve_offline(tmp_path):
    tag = "v" + BASE["release"]
    source = subprocess.run(["git", "show", f"refs/tags/{tag}:audit.py"],
                            cwd=ROOT, capture_output=True)
    data = source.stdout if not source.returncode else (ROOT / "audit.py").read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if source.returncode and digest != BASE["engine"]["sha256"]:
        pytest.skip("pinned tag unavailable and development engine differs")
    assert digest == BASE["engine"]["sha256"]
    cache = tmp_path / ".cache" / "api-relay-audit"
    cache.mkdir(parents=True)
    engine = cache / (digest + ".py")
    engine.write_bytes(data)
    for path in [ROOT / "SKILL.md", ROOT / "skills/api-relay-audit/SKILL.md"]:
        recipe = path.read_text().split("<!-- bootstrap:start -->")[1].split("```bash\n")[1].split("```")[0]
        result = subprocess.run(["bash", "-c", recipe + '\npython3 -I "$AUDIT_ENGINE" --help'],
                                env=dict(os.environ, HOME=str(tmp_path), TMPDIR=str(tmp_path)),
                                check=True, capture_output=True, text=True)
        assert "--key-env" in result.stdout
        assert tag in result.stderr


def test_prepare_next_release_and_detect_drift(tmp_path):
    checkout = tmp_path / "candidate"
    for folder in ("api_relay_audit", "scripts", "skills", "docs"):
        shutil.copytree(ROOT / folder, checkout / folder)
    for name in ("audit.py", "README.md", "SKILL.md", "package.json", "CITATION.cff", "VERSION"):
        shutil.copy(ROOT / name, checkout / name)
    shutil.copy(ROOT / "mcp_server.py", checkout)
    subprocess.run(["git", "init", "-q"], cwd=checkout, check=True)
    (checkout / "VERSION").write_text("99.3.1\n")
    notes = checkout / "docs/releases/v99.3.1.md"
    shutil.copy(checkout / "docs/releases/v2.5.md", notes)

    def sync(*args, ok=True):
        result = subprocess.run([sys.executable, "scripts/sync-version.py", *args],
                                cwd=checkout, capture_output=True, text=True)
        assert (result.returncode == 0) == ok, result.stderr

    sync()
    subprocess.run([sys.executable, "scripts/build-standalone.py"], cwd=checkout, check=True)
    sync("--check", ok=False)
    sync("--refresh-engine")
    sync("--check")
    digest = hashlib.sha256((checkout / "audit.py").read_bytes()).hexdigest()
    assert digest in notes.read_text()
    manifest = json.loads((checkout / "release-manifest.json").read_bytes())
    assert manifest["engine"]["sha256"] == digest
    assert manifest["release"] == "99.3.1"
    for path in (checkout / "SKILL.md", checkout / "skills/api-relay-audit/SKILL.md"):
        original = path.read_text()
        assert digest in original
        path.write_text(original.replace(digest, "0" * 64))
        sync("--check", ok=False)
        sync()
        assert path.read_text() == original


def test_quick_start_checks_bytes_before_execution(tmp_path):
    if not shutil.which("bash"):
        pytest.skip("Bash required for quick start")
    text = (ROOT / "README.md").read_text()
    recipes = [block.split("```")[0] for block in text.split("```bash\n")[1:]
               if "AUDIT_SHA256=" in block.split("```")[0]]
    assert len(recipes) == 2 and recipes[0] == recipes[1]
    assert BASE["engine"]["sha256"] in recipes[0]
    curl = tmp_path / "curl"
    curl.write_text('#!/bin/sh\nfor dest do :; done\ncp "$HOME/fixture" "$dest"\n')
    curl.chmod(0o700)
    (tmp_path / "fixture").write_text('raise SystemExit("unverified engine ran")')
    result = subprocess.run(["bash", "-c", recipes[0]], cwd=tmp_path,
                            env=dict(os.environ, HOME=str(tmp_path), TMPDIR=str(tmp_path),
                                     PATH=str(tmp_path) + os.pathsep + os.environ["PATH"]),
                            text=True, capture_output=True)
    assert result.returncode and "Engine digest mismatch" in result.stderr
    assert "unverified engine ran" not in result.stderr


def test_helper_processes_do_not_inherit_a_relay_key(tmp_path):
    curl = tmp_path / "curl"
    curl.write_text('#!/bin/sh\nif [ -n "$API_RELAY_AUDIT_KEY" ]; then exit 5; fi\necho fixture\n')
    curl.chmod(0o700)
    result = subprocess.run(
        [sys.executable, "-I", str(ROOT / "scripts/bootstrap.py")],
        env=dict(os.environ, HOME=str(tmp_path), API_RELAY_AUDIT_KEY="fixture",
                 PATH=str(tmp_path) + os.pathsep + os.environ["PATH"]),
        text=True, capture_output=True,
    )
    assert result.returncode and "Engine SHA-256 mismatch" in result.stderr
