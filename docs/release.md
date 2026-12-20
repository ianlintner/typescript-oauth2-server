# Release and upgrade runbook

This project is pre-1.0: no tag, GitHub Release or published container image
exists yet, and the `0.1.0` version in `package.json` is a placeholder. This
runbook describes the owner-tag process once Ian decides to cut a release. It
does not authorize anyone else to publish. The release workflow is
[`.github/workflows/release.yml`](../.github/workflows/release.yml); the gate
scripts are in [`scripts/release/`](../scripts/release/verify-gate.mjs).

## Compatibility and upgrade expectations

Supported boundaries are the wire/discovery/JWKS/protected-resource metadata
surface, `OAUTH2_*` environment configuration, the conformance seed interface,
the `migrate` CLI and forward-only storage compatibility. `src/` TypeScript
internals are not a public library API. Before upgrading, back up the database
and signing keys, run the migration status check and use a compatible binary;
see [operations.md](operations.md). The current `main` branch is the only
supported target until an owner-approved `1.0.x` window begins; see
[SECURITY.md](../SECURITY.md).

## Non-circular owner-tag sequence (D-TREL-1)

The tag is the trigger, and a GitHub Release never triggers the tag. Follow
the steps in order; each depends on the previous one being complete.

1. **Bump PR (Ian).** Ian reviews and merges a dedicated version/changelog
   bump PR on `main`: update `package.json` to the release version and move the
   `CHANGELOG.md` `[Unreleased]` entries into a dated section for that version.
   Any owner dispositions or `expected_contract_pin` for the release belong in
   [`.github/release-dispositions.json`](../.github/release-dispositions.json)
   and must be reviewed in that same PR. Before merging, Ian can run the local,
   read-only evidence collector under `gh auth` to check the projected gate:
   `node scripts/release/collect-evidence.mjs --mode rehearsal --tag v0.0.0-dryrun --include-owner-alerts`
   (the alert-including variant is local-only and cannot run inside Actions).
   No tag is created in this step.

2. **Owner pushes the tag (Ian).** After the bump PR is merged, Ian pushes tag
   `vX.Y.Z` (or `vX.Y.Z-rc.N` for a release candidate) on protected `main`,
   pointing at the exact merged bump commit. The tag must exist **before** any
   GitHub Release is created; the gate verifies that no release exists for the
   tag. Only `ianlintner` may push the tag and trigger the workflow.

3. **Workflow publishes.** The `push` of `v*` runs `verify-gate`, which
   collects read-only evidence and checks: `404` on
   `/releases/tags/{tag}` (no circular trigger), the tag/HEAD/commit exact
   match, open code-scanning alerts, the contract `expected_contract_pin`, and
   `ianlintner`'s approval of the merged bump PR. The `publish` job then pauses
   at `environment: release` for Ian's approval. After approval it builds
   `linux/amd64,linux/arm64`, generates an SPDX SBOM and SLSA provenance,
   pushes the immutable GHCR image to
   `ghcr.io/ianlintner/typescript-oauth2-server:<version>`, verifies the
   signed subjects, and prints the index/platform digests and the workflow run
   URL in the step summary and the `release-evidence` artifact.

4. **Manual GitHub Release (Ian).** Ian creates the GitHub Release from that
   evidence: release notes from the dated changelog section, and the image
   reference, digests and run URL from the `publish` job summary. The release
   is created only after the image exists; nothing in CI creates it.

## Write-free rehearsal (no publish, no tag)

Dispatch `.github/workflows/release.yml` with `ref` = `main` or a full commit
SHA from its history, `dry_run=true` and `candidate_tag=v0.0.0-dryrun`. The
`verify-gate` job runs the same checks in rehearsal mode (with projected
version/changelog and no publication), and the independent
`rehearsal-oci-build` job builds locally with `push: false`, emitting OCI
layout plus SPDX/SLSA and verifying it via
`node scripts/release/verify-gate.mjs --oci <layout> <digest> <sha>`. No GHCR
image, tag or GitHub Release is created; no job has `packages: write` or
`attestations: write` in rehearsal. Use this rehearsal before step 2 to catch
gate failures.

## Verifying published artifacts

Replace `<digest>` with the index digest from the `release-evidence` artifact
or the workflow summary. These commands are read-only:

```sh
docker buildx imagetools inspect \
  ghcr.io/ianlintner/typescript-oauth2-server:<version>
gh attestation verify \
  oci://ghcr.io/ianlintner/typescript-oauth2-server@sha256:<digest> \
  -R ianlintner/typescript-oauth2-server
```

For the SPDX predicate, verify the platform digest (not the index) and pin
the predicate type, for example:

```sh
gh attestation verify \
  oci://ghcr.io/ianlintner/typescript-oauth2-server@sha256:<platform-digest> \
  -R ianlintner/typescript-oauth2-server \
  --predicate-type https://spdx.dev/Document/v3.0 \
  --signer-workflow ianlintner/typescript-oauth2-server/.github/workflows/release.yml \
  --source-digest <commit-sha> --source-ref refs/tags/vX.Y.Z
```

SLSA provenance uses predicate type `https://slsa.dev/provenance/v1` and the
same `--signer-workflow`, `--source-digest` and `--source-ref` checks. Confirm
the SBOM is attached to both platform digests before accepting the artifact.

## Partial-publish recovery

An immutable published version is final. If publishing stops after the image
is pushed but before attestations or the GitHub Release are complete, **stop
and hand the state to Ian for reconciliation**; do not re-run the tag, push a
replacement manifest, overwrite the tag, or delete-and-retag the version.
Record the run URL, the pushed digest and which steps completed, verify what is
actually present with the read-only commands above, and publish a **new**
version for any corrected build. Never publish from a branch other than
`main`, and never bypass the `environment: release` approval.
