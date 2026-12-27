# Release Policy

API Relay Audit uses a manual release-prep PR plus a manual draft-release
workflow. PR labels declare release intent; they do not bump `VERSION`
automatically in Phase 1.

## Version Source

- `VERSION` is the only manual version source and must use
  `MAJOR.MINOR.PATCH` without a leading `v`.
- User-facing audit reports use a display version derived from `VERSION`:
  `2.3.0` displays as `v2.3`, while `2.3.1` displays as `v2.3.1`.
- Versioned skill downloads use the full release tag, for example `v2.3.0`.
- Run `python3 scripts/sync-version.py` after changing `VERSION`, then
  regenerate the standalone artifact with `python3 scripts/build-standalone.py`.

## PR Release Labels

Every pull request must carry exactly one of these labels:

| Label | Meaning |
| --- | --- |
| `release:patch` | Bug fix, false-positive/false-negative repair, documentation correction, or compatibility fix that does not change public audit semantics. |
| `release:minor` | New detector, new audit step, new profile capability, new public workflow, or meaningful release/distribution improvement. |
| `release:major` | Breaking CLI, report schema, risk-matrix, distribution, or compatibility change. |
| `release:none` | No user-facing release impact, such as CI-only maintenance or internal cleanup. |

Use the highest applicable label when a PR spans multiple categories.

## Release Prep

Before running the draft-release workflow:

1. Update `VERSION` in a release-prep PR.
2. Run `python3 scripts/sync-version.py`.
3. Run `python3 scripts/build-standalone.py`, then
   `python3 scripts/sync-version.py --refresh-engine` in a full checkout
   with current tags. The new notes must contain a standalone SHA-256 field
   with the previous digest or `TO_BE_REGENERATED`. This step freezes the
   rebuilt digest in the notes, manifest and both Skills. Run
   `python3 scripts/sync-version.py --check` before committing. A development
   checkout may differ from a published tag with the same VERSION.
4. Run `python3 scripts/collect-metrics.py` and sync public test counts if they changed.
5. Confirm the expected release notes file exists:
   - `docs/releases/vX.Y.md` for `X.Y.0`
   - `docs/releases/vX.Y.Z.md` for patch releases

The release workflow validates and creates a draft GitHub Release. It must not
edit `master`; source changes belong in the release-prep PR.

Run the draft-release workflow only from `master` after the release-prep PR is
merged. Create the draft release immediately after merge. A draft release can
exist without creating a public Git tag, so it does not prove that versioned
download commands work. State this limitation in candidate notes, and verify
the tag and pinned downloads after publication before announcing availability.

## Publish and Verify

A successful draft-release workflow means only that the draft is ready for
maintainer review. Before clicking **Publish release**, confirm that:

1. The version, tag, and target commit match `VERSION` and the merged
   release-prep commit.
2. The release notes are complete for that version.
3. Both `audit.py` and `audit.py.sha256` are attached, and the workflow's
   artifact-provenance verification passed.

After publication, confirm that the release is no longer a draft, GitHub's
Latest Release matches `VERSION`, the tag resolves to the expected release
commit, and both assets remain attached. Never replace assets on a published
release to repair a mismatch; fix the source and publish a new patch release.

## Standalone Artifact Provenance

Each release has one authoritative standalone artifact: `audit.py` at the
release tag. The GitHub Release asset `audit.py` must be byte-identical to that
tagged file, and `audit.py.sha256` must be the SHA-256 digest of the uploaded
asset.

The draft-release workflow enforces this after creating or resuming the draft
release:

```bash
python3 scripts/verify-release-artifact.py --tag vX.Y.Z --source-ref <release-commit>
```

The verifier checks all three links in the chain:

1. `git show <release-commit>:audit.py` while the release is draft, and
   `git show vX.Y.Z:audit.py` after publication
2. the generated standalone artifact for the checked-out source
3. the downloaded GitHub Release `audit.py` and `audit.py.sha256` assets

If any byte differs, the release is not reproducible and must not be published.
Do not manually replace release assets to paper over drift. Fix the source and
regenerate `audit.py`. A rerun may replace assets only when the existing release
is still a draft targeting the exact same commit. Published releases, draft
target mismatches, and orphaned tag-only states fail closed and require explicit
maintainer recovery.

## Signed Skill updates

The manifest records the pinned engine version and digest alongside the
bootstrap and MCP reader capabilities in this checkout. The reader may ship
independently. Its version describes the adapter, not the Python SDK.
For a new engine release, compare the manifest with the final tag and asset
using `scripts/verify-release-artifact.py`. The draft workflow only handles the
engine assets. To enable signed discovery, sign the exact checked manifest
on a trusted maintainer machine using a separately managed release key:

```bash
ssh-keygen -Y sign -f "$RELEASE_SIGNING_KEY" -n api-relay-audit-release release-manifest.json
ssh-keygen -Y verify -f release-signers -I api-relay-audit \
  -n api-relay-audit-release -s release-manifest.json.sig < release-manifest.json
```

Check the public key fingerprint against a trusted copy before signing.
Attach both `release-manifest.json` and `release-manifest.json.sig` to the
corresponding approved GitHub release. Check the [bootstrap](skill-distribution.md#bootstrap-and-updates)
against the published assets. Keep private keys outside the repository.
Verify catalog updates separately from source checks.
