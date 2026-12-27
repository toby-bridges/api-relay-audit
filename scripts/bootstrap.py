"""Resolve a verified engine without executing it. Embedded in both Skills."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

REPO = "toby-bridges/api-relay-audit"
RELEASES = f"https://github.com/{REPO}/releases"
BOOTSTRAP_VERSION = "1.0.1"
RELEASE_SIGNER = 'api-relay-audit namespaces="api-relay-audit-release" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEP6as6jgQCsLbNpKK6MmODcw38/HA44BwyH6uxBC+Bl'


def version(value):
    if not re.fullmatch(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}", value):
        raise ValueError("Expected a stable X.Y.Z version")
    return tuple(map(int, value.split(".")))


def helper_env():
    env = os.environ.copy()
    env.pop("API_RELAY_AUDIT_KEY", None)
    return env


def fetch(url):
    return subprocess.check_output([
        "curl", "-q", "-fsSL", "--proto", "=https", "--max-time", "45",
        "--max-filesize", "4194304", url,
    ], env=helper_env())


def atomic_write(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
        tmp.write(data)
    try:
        os.replace(tmp.name, path)
    finally:
        if os.path.exists(tmp.name):
            os.unlink(tmp.name)


def verified_manifest(raw, signature, signers):
    if signers is not None and not Path(signers).is_absolute():
        raise ValueError("Set API_RELAY_AUDIT_SIGNERS to a trusted absolute allowed_signers path")
    with tempfile.TemporaryDirectory() as folder:
        if signers is None:
            signers = str(Path(folder) / "allowed_signers")
            Path(signers).write_text(RELEASE_SIGNER + "\n", encoding="ascii")
        sig = Path(folder) / "manifest.sig"
        sig.write_bytes(signature)
        subprocess.run([
            "ssh-keygen", "-Y", "verify", "-f", signers, "-I", "api-relay-audit",
            "-n", "api-relay-audit-release", "-s", str(sig),
        ], input=raw, stdout=subprocess.DEVNULL, check=True, env=helper_env())
    manifest = json.loads(raw)
    version(manifest["release"])
    if not re.fullmatch("[0-9a-f]{64}", manifest["engine"]["sha256"]):
        raise ValueError("Invalid signed digest")
    if (manifest["repository"] != REPO or type(manifest["format"]) is not int
            or manifest["format"] != 1 or type(manifest["report_schema"]) is not int
            or manifest["report_schema"] != 1
            or version(manifest["min_bootstrap"]) > version(BOOTSTRAP_VERSION)):
        raise ValueError("Incompatible release manifest. Refresh the Skill.")
    return manifest


def cached_manifest(path, signers):
    saved = json.loads(path.read_bytes())
    manifest = verified_manifest(saved["body"].encode(), saved["sig"].encode(), signers)
    if manifest["release"] != path.stem:
        raise ValueError("Cached release mismatch")
    return manifest


def resolve(base, cache, args):
    cache.mkdir(mode=0o700, parents=True, exist_ok=True)
    signers = os.environ.get("API_RELAY_AUDIT_SIGNERS")
    selected = base
    # Each accepted release has one atomic record. Concurrent updates cannot
    # replace a newer version with an older one.
    records = list(cache.glob("*.signed"))
    if args.pin:
        if version(args.pin) < version(base["release"]):
            raise ValueError("Use the matching historical Skill for older releases")
        # A pin can reuse an accepted update or a previous one-shot pin.
        # Never promote the latter into the default selection.
        records = [p for p in records if p.stem == args.pin]
        pinned = cache / (args.pin + ".pin")
        if not records and pinned.exists():
            records.append(pinned)
    newest = max(records, key=lambda p: version(p.stem), default=None)
    if newest and version(newest.stem) > version(base["release"]):
        selected = cached_manifest(newest, signers)

    record = None
    if args.check_updates or args.update or (args.pin and args.pin != selected["release"]):
        ref = "download/v" + args.pin if args.pin else "latest/download"
        url = f"{RELEASES}/{ref}/release-manifest.json"
        raw = fetch(url)
        sig = fetch(url + ".sig")
        candidate = verified_manifest(raw, sig, signers)
        wanted = version(candidate["release"])
        current = version(selected["release"])
        if args.pin and candidate["release"] != args.pin:
            raise ValueError("Requested pin mismatch")
        if wanted < current or (wanted == current and candidate["engine"] != selected["engine"]):
            raise ValueError("Rollback or changed release digest")
        pinned = cache / (candidate["release"] + ".pin")
        if pinned.exists() and cached_manifest(pinned, signers)["engine"] != candidate["engine"]:
            raise ValueError("Previously pinned version has changed release digest")
        if args.check_updates:
            print(json.dumps({"current": selected["release"], "available": candidate["release"]}))
            return
        if wanted > current:
            selected = candidate
            record = json.dumps({"body": raw.decode(), "sig": sig.decode()}).encode()

    release = selected["release"]
    digest = selected["engine"]["sha256"]
    if not re.fullmatch("[0-9a-f]{64}", digest):
        raise ValueError("Invalid SHA-256")
    engine = cache / (digest + ".py")
    cached = engine.exists()
    data = engine.read_bytes() if cached else fetch(
        f"https://raw.githubusercontent.com/{REPO}/v{release}/audit.py")
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError("Engine SHA-256 mismatch")
    if not cached:
        atomic_write(engine, data)
    if record:
        suffix = ".pin" if args.pin else ".signed"
        atomic_write(cache / (release + suffix), record)
    print(f"Verified API Relay Audit v{release}", file=sys.stderr)
    print(engine)


def main(base):
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--pin", metavar="X.Y.Z")
    mode.add_argument("--check-updates", action="store_true")
    mode.add_argument("--update", action="store_true")
    try:
        resolve(base, Path.home() / ".cache" / "api-relay-audit", parser.parse_args())
    except (OSError, ValueError, TypeError, KeyError, subprocess.CalledProcessError) as exc:
        raise SystemExit(f"Bootstrap failed: {exc}") from None


if __name__ == "__main__":
    main(json.loads((Path(__file__).resolve().parents[1] / "release-manifest.json").read_bytes()))
