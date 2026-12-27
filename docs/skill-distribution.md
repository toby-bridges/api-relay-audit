# DeepSeek Harness Plugin Distribution

DeepSeek Harness is the primary integration distribution target for API Relay
Audit. This document is operational release documentation, not a user-facing
safety claim.

## Current Distribution Files

| Target | File | Role |
| --- | --- | --- |
| DeepSeek Harness | `package.json`, `dsh/` | Active GitHub-installable bundle that registers `/relay-audit` on DSH command-compatible clients and carries the generated standalone `audit.py`. |
| OpenClaw | `SKILL.md` | OpenClaw metadata and canonical Skill instructions. |
| Hermes Agent | `skills/api-relay-audit/SKILL.md` | Hermes metadata and the same generated bootstrap body for single-file catalogs. |

All retained integration files must stay aligned with the current audit surface:

- version `2.6.1`
- audit script ref `v2.6.1`
- 14 audit steps
- local-first execution
- API key not repeated in chat, logs, filenames, or public comments
- no claim that a relay is certified safe
- Hermes platform support includes Linux, macOS, and Windows. The Windows
  contract is Python 3 + `curl` with Git Bash or an equivalent POSIX shell for
  the one-shot recipe; direct local `python audit.py ...` commands can also run
  from PowerShell.

The skill files and DSH package are versioned distribution artifacts, so their `audit.py`
download commands must use an immutable tag or commit SHA. Do not publish a
versioned skill that downloads mutable `master/audit.py`.

## Bootstrap and updates

The root Skill owns the prose. Edit `scripts/bootstrap.py` for resolver changes,
then run `python3 scripts/sync-version.py` to render both standalone Skill files.
Keep platform metadata above each closing frontmatter delimiter. Distribute the
subdirectory Skill to catalogs that accept a single file. Existing hosted copies
need one refresh to gain the bootstrap.

With a trusted checkout, these commands also work directly. With a standalone
Skill use its temporary `bootstrap.py` path in place of `scripts/bootstrap.py`.

```bash
python3 -I scripts/bootstrap.py
python3 -I scripts/bootstrap.py --check-updates
python3 -I scripts/bootstrap.py --update
python3 -I scripts/bootstrap.py --pin 2.6.1
```

The default prints a verified local script path. It prefers the highest accepted
signed release above the embedded baseline and fetches missing bytes from the
corresponding GitHub tag. The cache is under `~/.cache/api-relay-audit`.
Update checks only report versions. An explicit update verifies the detached
signature, compatibility and digest before recording the selection. A failed
update leaves the previous selection available to the default command.
A pin selects one invocation. Its signed metadata is cached separately for
offline reuse and digest checks without changing the default. For versions
below the embedded baseline use
the matching historical Skill. Never execute files after verification errors.

Obtain the initial Skill from a trusted source. Signed updates use OpenSSH and
the release public key embedded in the Skill (also in [release-signers](../release-signers)).
To override it, set `API_RELAY_AUDIT_SIGNERS` to an absolute path to an independently
trusted OpenSSH allowed_signers file. Keep any override available for offline
revalidation. Never trust keys supplied by the update itself. A key change
requires a trusted Skill refresh or an independently provisioned override.

MCP is a local report reader. Compare its file with `mcp_sha256` in the verified
manifest and call `get_version` after restarting it. Use `check_compatibility`
before summarizing a report. Updating the engine leaves MCP installations untouched.

## TLS and installation

Use a trusted checkout of the intended release for an operator-managed install.
For Hermes, copy only `skills/api-relay-audit/SKILL.md` to the agent's local
skills directory after verifying the release source. The Skill never needs to
install itself. Keep free-form report content out of agent instructions.

Remote relays require HTTPS. Use a base URL without userinfo, query or fragment.
For private CAs configure `SSL_CERT_FILE` (Python) and `CURL_CA_BUNDLE` (curl)
from an independent trust source. Do not bypass certificate errors. HTTP is
limited to localhost, 127.0.0.1 and ::1 for local testing.

## DeepSeek Harness

The DSH bundle is deliberately prebuilt JavaScript with no `prepare` or build
hook. A Git install therefore does not require pnpm's install-time build
allowlist. Install an immutable repository revision into each intended
profile:

```bash
set -euo pipefail
DSH_PLUGIN_REF=v2.6.1
DSH_PLUGIN_COMMIT="$(git rev-parse --verify "refs/tags/${DSH_PLUGIN_REF}^{commit}")"
test "$DSH_PLUGIN_COMMIT" = "$(git rev-parse HEAD)"
dsh plugin --profile web add "github:toby-bridges/api-relay-audit#${DSH_PLUGIN_COMMIT}"
dsh plugin --profile cc-tui add "github:toby-bridges/api-relay-audit#${DSH_PLUGIN_COMMIT}"
```

A prebuilt npm distribution and real Windows package acceptance are prepared
separately from publication. See [the preparation runbook](./distribution/dsh-npm-preparation.md)
for candidate verification, registry integrity, and approval gates. Keep the
Git instructions above until the public registry package has been verified;
neither a passing CI run nor a GitHub Release publishes an npm package or
updates an existing user's profile.

Compatibility contract:

- official rc.6 Web and `dsh-cc-tui` `0.4.1` composition passed in CI;
- isolated DSH `0.1.7-rc.2` and `0.2.0-rc.2` Web profile install, boot,
  and installed-handler connectivity checks passed;
- requires the DSH profile/bundle loader and `@deepseek-ai/dsh-commands`;
- resolves `baseURL`, model, and `apiKeyEnv` from the current configurable
  provider, with explicit command overrides for missing facts;
- resolves the credential per invocation and keeps the value out of the DSH
  command input, audit process argv, and curl process argv; the older
  `v2.4.0` tag can still place it in curl process argv during error and stream
  probes;
- accepts Claude routes over either Anthropic-compatible or OpenAI-compatible
  APIs, but refuses non-Claude model families because the current identity and
  stream-integrity baselines are Claude-specific;
- writes reports under the current session workspace by default.

The `v2.5.0` source accepts only the three exact DSH peer versions listed
above. A minimal service harness invoked each newer installed bundle's command
handler and completed a two-format connectivity check against a local fixture.
Interactive command rendering and Desktop profiles have not been verified. The
immutable `v2.4.0` tag has only the rc.6 peer declaration and does not contain
this adaptation.

Post-install verification:

```bash
dsh --profile web --dump-config
dsh --profile cc-tui --dump-config
```

Both dumps must contain the `api-relay-audit` row. In a configured session,
`/relay-audit --connectivity` should create a local Markdown report without
placing the API key in the command input, result, process argv, or logs.

The v2.5 host matrix and evidence limits are in
[`releases/v2.5.md`](./releases/v2.5.md). The earlier
[`distribution-verification-v2.4.0.md`](./distribution-verification-v2.4.0.md)
documents the immutable prior tag.

## Non-Primary Integrations

### skills.sh and Cursor Directory preparation

The shared instruction body in `SKILL.md` and
`skills/api-relay-audit/SKILL.md` is being prepared for these two discovery
channels. The nested directory is the recommended installation source; a root
installation can copy the whole repository. OpenClaw and Hermes metadata remain
for existing direct users.

See [the local preparation and approval packet](distribution/skills-cursor/README.md)
for installation evidence and proposed submission fields. This is an unpublished
candidate: local installation and detector checks do not establish a hosted
listing. Public repository changes and channel submissions require approval.

### Other retained integrations

The root OpenClaw `SKILL.md` and Hermes
`skills/api-relay-audit/SKILL.md` remain available to existing direct users.
They are maintained for compatibility, but neither is an active registry
publication target or a release blocker. In particular, API Relay Audit does
not publish to ClawHub.

## Search Positioning

Primary concepts stay unchanged:

- API Relay Audit
- AI API relay security audit
- LLM proxy security

Do not merge these project-level query families into one marketplace slogan:

- API relay audit
- prompt injection audit
- model substitution signals
- Web3 relay audit

DSH-specific long-tail phrases:

- DSH plugin for AI API relay audit
- DeepSeek Harness Claude relay security audit

Use these phrases naturally in README and Pages. Do not rename the project or
make DeepSeek Harness the primary project concept.
