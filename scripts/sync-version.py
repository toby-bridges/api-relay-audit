#!/usr/bin/env python3
"""Sync release-version surfaces from the root VERSION file.

Default mode rewrites derived version surfaces. ``--check`` verifies the same
surfaces without writing. The root VERSION file is the only manual version
source for release preparation.
"""

from __future__ import annotations

import argparse
import ast
import difflib
import hashlib
import json
import subprocess
import re
import sys
from dataclasses import dataclass
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parent.parent
VERSION_FILE = REPO_ROOT / "VERSION"


SEMVER_RE = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$"
)
DISPLAY_VERSION_RE = r"v\d+\.\d+(?:\.\d+)?"
FULL_VERSION_RE = r"\d+\.\d+\.\d+"


@dataclass(frozen=True)
class Version:
    major: int
    minor: int
    patch: int

    @property
    def full(self) -> str:
        return f"{self.major}.{self.minor}.{self.patch}"

    @property
    def tag(self) -> str:
        return f"v{self.full}"

    @property
    def display(self) -> str:
        if self.patch == 0:
            return f"v{self.major}.{self.minor}"
        return self.tag

    @property
    def release_notes_path(self) -> Path:
        return REPO_ROOT / "docs" / "releases" / f"{self.display}.md"


@dataclass(frozen=True)
class PlannedFile:
    path: Path
    expected: str


def parse_version(text: str) -> Version:
    value = text.strip()
    match = SEMVER_RE.fullmatch(value)
    if not match:
        raise ValueError(
            f"VERSION must be MAJOR.MINOR.PATCH SemVer without prefix: {value!r}"
        )
    major, minor, patch = (int(part) for part in match.groups())
    return Version(major, minor, patch)


def read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def version_from_file() -> Version:
    return parse_version(read_text(VERSION_FILE))


def replace_regex(
    text: str,
    pattern: str,
    replacement: str,
    path: Path,
    *,
    required: bool = True,
) -> str:
    updated, count = re.subn(
        pattern,
        lambda _match: replacement,
        text,
        flags=re.MULTILINE,
    )
    if required and count == 0:
        rel = path.relative_to(REPO_ROOT)
        raise ValueError(f"{rel}: pattern not found: {pattern}")
    return updated


def sync_audit_script(version: Version, path: Path) -> str:
    text = read_text(path)
    text = replace_regex(
        text,
        rf"API Relay Security Audit Tool {DISPLAY_VERSION_RE}",
        f"API Relay Security Audit Tool {version.display}",
        path,
    )
    return replace_regex(
        text,
        rf'^TOOL_VERSION_FALLBACK = "{FULL_VERSION_RE}"$',
        f'TOOL_VERSION_FALLBACK = "{version.full}"',
        path,
    )


def sync_build_standalone(version: Version, path: Path) -> str:
    text = read_text(path)
    if "def display_version_from_file()" in text and '"VERSION"' in text:
        return text
    return replace_regex(
        text,
        rf"API Relay Security Audit Tool {DISPLAY_VERSION_RE} --- Standalone Edition",
        f"API Relay Security Audit Tool {version.display} --- Standalone Edition",
        path,
    )


def sync_package_init(version: Version, path: Path) -> str:
    text = read_text(path)
    return replace_regex(
        text,
        rf'^__version__ = "{FULL_VERSION_RE}"$',
        f'__version__ = "{version.full}"',
        path,
    )


def sync_dsh_package(version: Version, path: Path) -> str:
    text = read_text(path)
    return replace_regex(
        text,
        rf'^  "version": "{FULL_VERSION_RE}",$',
        f'  "version": "{version.full}",',
        path,
    )


def constant(path, name):
    for node in ast.parse(read_text(REPO_ROOT / path)).body:
        if isinstance(node, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id == name for target in node.targets
        ):
            return ast.literal_eval(node.value)
    raise ValueError(f"Missing {name} in {path}")


def release_manifest(version: Version, digest: str) -> dict:
    # Read literal metadata without importing the optional MCP SDK.
    schemas = constant("mcp_server.py", "SUPPORTED_SCHEMAS")
    if 1 not in schemas:
        raise ValueError("The current report schema must be readable by MCP")
    return {
        "format": 1,
        "repository": "toby-bridges/api-relay-audit",
        "release": version.full,
        "engine": {"sha256": digest},
        "bootstrap_version": constant("scripts/bootstrap.py", "BOOTSTRAP_VERSION"),
        "min_bootstrap": "1.0.0",
        "report_schema": 1,
        "mcp_sha256": hashlib.sha256((REPO_ROOT / "mcp_server.py").read_bytes()).hexdigest(),
        "mcp": {
            "version": constant("mcp_server.py", "MCP_VERSION"),
            "supported_report_schemas": schemas,
        },
    }


def skill_body(manifest: dict) -> str:
    source = read_text(REPO_ROOT / "scripts/bootstrap.py")
    code, separator, _ = source.partition('if __name__ == "__main__":')
    if not separator:
        raise ValueError("Missing bootstrap entry point")
    recipe = [
        "<!-- bootstrap:start -->",
        "Pinned engine: v" + manifest["release"],
        "",
        "```bash",
        "set -euo pipefail",
        'AUDIT_WORKDIR="$(mktemp -d)"',
        """cat > "$AUDIT_WORKDIR/bootstrap.py" <<'PY'""",
        code.rstrip(),
        "",
        "main(" + json.dumps(manifest, indent=4, sort_keys=True) + ")",
        "PY",
        'AUDIT_ENGINE="$(python3 -I "$AUDIT_WORKDIR/bootstrap.py")"',
        "```",
        "<!-- bootstrap:end -->",
    ]
    body = read_text(REPO_ROOT / "SKILL.md").split("\n---\n", 1)[1]
    pattern = r"<!-- bootstrap:start -->.*?<!-- bootstrap:end -->"
    updated, count = re.subn(pattern, lambda _: "\n".join(recipe), body, flags=re.S)
    if count != 1:
        raise ValueError("Expected one bootstrap block")
    return updated


def sync_skill(version: Version, path: Path, body: str) -> str:
    header = read_text(path).split("\n---\n", 1)[0]
    header = replace_regex(header, rf"^version:\s+{FULL_VERSION_RE}$",
                           f"version: {version.full}", path)
    return header + "\n---\n" + body


def sync_skill_distribution(version: Version, path: Path) -> str:
    text = read_text(path)
    text = replace_regex(
        text,
        rf"- version `{FULL_VERSION_RE}`",
        f"- version `{version.full}`",
        path,
    )
    text = replace_regex(
        text,
        r"- audit script ref `[^`]+`",
        f"- audit script ref `{version.tag}`",
        path,
    )
    text = replace_regex(
        text,
        rf"^DSH_PLUGIN_REF=v{FULL_VERSION_RE}$",
        f"DSH_PLUGIN_REF={version.tag}",
        path,
    )
    return replace_regex(text, rf"^python3 -I scripts/bootstrap.py --pin {FULL_VERSION_RE}$",
                         f"python3 -I scripts/bootstrap.py --pin {version.full}", path)


def sync_readme(version: Version, path: Path, digest: str) -> str:
    text = read_text(path)
    for prefix in ("AUDIT_SCRIPT_REF=", "DSH_PLUGIN_REF=", "| Version | `", "| 版本 | `"):
        text = replace_regex(text, rf"^{re.escape(prefix)}v{FULL_VERSION_RE}",
                             prefix + version.tag, path)
    return replace_regex(text, r"^AUDIT_SHA256=(?:[0-9a-f]{64}|TO_BE_REGENERATED)$",
                         "AUDIT_SHA256=" + digest, path)


def sync_citation(version: Version, path: Path) -> str:
    text = read_text(path)
    return replace_regex(
        text,
        r'^version: "\d+\.\d+(?:\.\d+)?"$',
        f'version: "{version.full}"',
        path,
    )


def sync_release_notes(version: Version, path: Path) -> str:
    if not path.exists():
        rel = path.relative_to(REPO_ROOT)
        raise FileNotFoundError(
            f"{rel} is required for release {version.tag}; create it before syncing"
        )
    text = read_text(path)
    text = replace_regex(
        text,
        rf"^# {DISPLAY_VERSION_RE}:",
        f"# {version.display}:",
        path,
    )
    text = replace_regex(
        text,
        rf"API Relay Audit {DISPLAY_VERSION_RE}",
        f"API Relay Audit {version.display}",
        path,
    )
    text = replace_regex(
        text,
        r"^AUDIT_SCRIPT_REF=[^\s]+$",
        f"AUDIT_SCRIPT_REF={version.tag}",
        path,
    )
    return text


def sync_python_explanation(version: Version, path: Path) -> str:
    text = read_text(path)
    return replace_regex(
        text,
        rf'__version__ = "{FULL_VERSION_RE}"',
        f'__version__ = "{version.full}"',
        path,
    )


def engine_pin(version: Version, refresh: bool, checking: bool) -> tuple[str, str]:
    """Prefer immutable tag bytes. Never repin published releases to a development build."""
    notes = sync_release_notes(version, version.release_notes_path)
    pattern = r"Standalone `audit.py` SHA-256: `([a-f0-9]{64}|TO_BE_REGENERATED)`"
    match = re.search(pattern, notes)
    if not match:
        raise ValueError("Missing standalone SHA-256 field in release notes")
    digest = match.group(1)
    tagged = None
    shallow = True
    if (REPO_ROOT / ".git").exists():
        tags = subprocess.check_output(["git", "tag", "--list", version.tag], cwd=REPO_ROOT)
        if tags.strip():
            tagged = subprocess.check_output(
                ["git", "show", f"refs/tags/{version.tag}:audit.py"], cwd=REPO_ROOT,
            )
        else:
            shallow = subprocess.check_output(
                ["git", "rev-parse", "--is-shallow-repository"], cwd=REPO_ROOT,
                text=True,
            ).strip() == "true"
    if refresh:
        if tagged is not None or shallow:
            raise ValueError("Freezing requires an untagged version and a full checkout")
        subprocess.run([sys.executable, "scripts/build-standalone.py", "--check"],
                       cwd=REPO_ROOT, check=True)
        engine = (REPO_ROOT / "audit.py").read_bytes()
        if f'TOOL_VERSION_FALLBACK = "{version.full}"'.encode() not in engine:
            raise ValueError("Sync the version and rebuild audit.py before freezing it")
        digest = hashlib.sha256(engine).hexdigest()
    elif tagged is not None:
        digest = hashlib.sha256(tagged).hexdigest()
    elif not shallow:
        # A release-prep checkout must catch a stale digest even if every
        # generated surface agrees with the same stale release notes.
        engine_digest = hashlib.sha256((REPO_ROOT / "audit.py").read_bytes()).hexdigest()
        if digest != engine_digest and checking:
            raise ValueError("Untagged release: rebuild audit.py and run --refresh-engine")
    return notes[:match.start(1)] + digest + notes[match.end(1):], digest


def planned_files(version: Version, refresh_engine=False, checking=False) -> list[PlannedFile]:
    audit_script = REPO_ROOT / "scripts" / "audit.py"
    build_standalone = REPO_ROOT / "scripts" / "build-standalone.py"
    package_init = REPO_ROOT / "api_relay_audit" / "__init__.py"
    dsh_package = REPO_ROOT / "package.json"
    root_skill = REPO_ROOT / "SKILL.md"
    hermes_skill = REPO_ROOT / "skills" / "api-relay-audit" / "SKILL.md"
    skill_distribution = REPO_ROOT / "docs" / "skill-distribution.md"
    python_explanation = REPO_ROOT / "docs" / "python-code-explanation-zh.md"
    citation = REPO_ROOT / "CITATION.cff"

    notes, digest = engine_pin(version, refresh_engine, checking)
    manifest = release_manifest(version, digest)
    body = skill_body(manifest)
    readme = REPO_ROOT / "README.md"
    signer = constant("scripts/bootstrap.py", "RELEASE_SIGNER")
    return [
        PlannedFile(readme, sync_readme(version, readme, digest)),
        PlannedFile(REPO_ROOT / "release-signers", signer + "\n"),
        PlannedFile(REPO_ROOT / "release-manifest.json",
                    json.dumps(manifest, indent=2, sort_keys=True) + "\n"),
        PlannedFile(audit_script, sync_audit_script(version, audit_script)),
        PlannedFile(build_standalone, sync_build_standalone(version, build_standalone)),
        PlannedFile(package_init, sync_package_init(version, package_init)),
        PlannedFile(dsh_package, sync_dsh_package(version, dsh_package)),
        PlannedFile(root_skill, sync_skill(version, root_skill, body)),
        PlannedFile(hermes_skill, sync_skill(version, hermes_skill, body)),
        PlannedFile(
            skill_distribution,
            sync_skill_distribution(version, skill_distribution),
        ),
        PlannedFile(
            python_explanation,
            sync_python_explanation(version, python_explanation),
        ),
        PlannedFile(citation, sync_citation(version, citation)),
        PlannedFile(
            version.release_notes_path,
            notes,
        ),
    ]


def diff_text(path: Path, current: str, expected: str) -> str:
    return "\n".join(
        difflib.unified_diff(
            current.splitlines(),
            expected.splitlines(),
            fromfile=f"{path.relative_to(REPO_ROOT)} (current)",
            tofile=f"{path.relative_to(REPO_ROOT)} (expected)",
            lineterm="",
            n=3,
        )
    )


def check(version: Version) -> int:
    failures = []
    notes = read_text(version.release_notes_path)
    if "TO_BE_REGENERATED" in notes:
        raise ValueError("Freeze the engine with --refresh-engine after rebuilding")
    for planned in planned_files(version, checking=True):
        current = read_text(planned.path) if planned.path.exists() else ""
        if current == planned.expected:
            continue
        failures.append(diff_text(planned.path, current, planned.expected))

    if failures:
        print("Version drift detected. Regenerate with: python3 scripts/sync-version.py", file=sys.stderr)
        print("\n\n".join(failures), file=sys.stderr)
        return 1

    print(f"Version sync check passed for {version.tag}.")
    return 0


def write(version: Version, refresh_engine=False) -> int:
    changed = []
    for planned in planned_files(version, refresh_engine):
        current = read_text(planned.path) if planned.path.exists() else ""
        if current == planned.expected:
            continue
        planned.path.write_text(planned.expected, encoding="utf-8")
        changed.append(planned.path.relative_to(REPO_ROOT))

    if changed:
        for path in changed:
            print(f"Wrote {path}")
    else:
        print(f"Version surfaces already synced for {version.tag}.")
    return 0


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description="Sync or check versioned release surfaces from VERSION."
    )
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--refresh-engine", action="store_true",
                       help="Freeze a rebuilt, untagged release into notes, manifest and Skills.")
    modes.add_argument(
        "--check",
        action="store_true",
        help="Fail if any derived version surface is stale.",
    )
    parser.add_argument(
        "--show",
        choices=["full", "display", "tag", "release-notes"],
        help="Print a derived version value and exit without writing.",
    )
    return parser.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)
    try:
        version = version_from_file()
        if args.show:
            values = {
                "full": version.full,
                "display": version.display,
                "tag": version.tag,
                "release-notes": str(version.release_notes_path.relative_to(REPO_ROOT)),
            }
            print(values[args.show])
            return 0
        if args.check:
            return check(version)
        return write(version, args.refresh_engine)
    except Exception as exc:
        print(f"sync-version.py: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
