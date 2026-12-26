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

### Running and reading the post-merge rehearsal

The rehearsal is a gate on a commit in `main` history, not on a pull-request
head. `verify-gate` materialises only a commit that is an ancestor of
`refs/remotes/origin/main` (`release.yml`, the `candidate` step) and the gate
requires the merged PR for that exact commit to carry `ianlintner`'s
`APPROVED` review on its reviewed head (`verify-gate.mjs`, `approved`), plus
completed, trusted `push` checks on `main` for that commit. A PR that has not
merged cannot produce a successful rehearsal, and green PR checks are not one.
Do not dispatch a rehearsal for an unmerged head, and do not treat a failed
pre-merge attempt as evidence.

Run the rehearsal only after an exact-head owner-approved PR is merged:

1. Dispatch `.github/workflows/release.yml` with `ref` = the merged commit SHA
   (or `main` when that is the same commit) and `dry_run=true`. The run has two
   jobs, and a rehearsal passes only when both are green:
   - `verify-gate` — collects the evidence, runs `verify-gate.mjs` and uploads
     the resulting `gate.json` as the `release-gate` artifact, and prints the
     same JSON in the `Summarize decision` step summary. This job fails closed
     when any open blocking alert has no owner disposition (see below).
   - `rehearsal-oci-build` — the second, independent check. It builds
     `linux/amd64` and `linux/arm64` locally (`push: false`) and verifies the
     OCI layout and the local SPDX/SLSA attestations for each platform digest
     with `node scripts/release/verify-gate.mjs --oci`. A green `verify-gate`
     with a failed or skipped `rehearsal-oci-build` is not a passing
     rehearsal, and a failed `verify-gate` with a green
     `rehearsal-oci-build` is not either.
2. `publish` must be skipped. It is `if:`-gated to a `v*` tag push by
   `ianlintner`, so a `workflow_dispatch` run never runs it; check that no
   `publish` job ran and that no GHCR image, tag or GitHub Release was created
   for `v0.0.0-dryrun`.
3. Download the `release-gate` artifact
   (`gh run download <run-id> -n release-gate`) or read the `verify-gate` job
   summary, and read `gate.json` as JSON: `ok`, `mode` (`rehearsal`), `tag`
   (`v0.0.0-dryrun`), `sha` (the merged commit), `version` (`0.0.0-dryrun`),
   `image`, `requiredChecks` and `errors`.

   `ok: true` with `errors: []` means the rehearsal is fully green. That
   is a different statement from T-REL readiness: T-REL acceptance #3 also
   allows a rehearsal whose only remaining `verify-gate` errors are the named
   pending Scorecard alerts. A Scorecard alert stays open and blocking while
   `.github/release-dispositions.json` has no owner disposition for it, and the
   gate fails closed on it in both modes: `errors` then lists exactly those
   alerts as `scorecard #<id>` entries (pending codes at the time of writing:
   `#25`, `#29`, `#32`, `#33` — read the live codes to confirm). So a
   rehearsal counts as T-REL evidence only when every entry in `errors` is one
   of those named pending Scorecard alerts and both jobs are otherwise green.
   That residual is the accepted, known cause recorded as the rehearsal
   evidence; it is not an approval or a risk acceptance, and no worker may add
   a disposition to make the gate pass. Any other error — a missing or
   untrusted check, a missing main protection, a missing exact owner approval,
   an invalid contract pin, a release that is not proven absent — is a gate
   failure to fix, not one to accept.
4. Record the run URL, the merged commit SHA, both job conclusions and the
   exact `errors` list as the rehearsal evidence before closing T-REL.

### Local owner-only preflight (not hosted evidence)

Ian can check the projected gate locally, read-only, under `gh auth`. This is
a preflight, not the rehearsal: it prints the evidence JSON that
`collect-evidence.mjs` gathers, which is the *input* to the verifier — not a
`gate.json` and not a verdict. Run it from a clean checkout of `main`:

```sh
node scripts/release/collect-evidence.mjs --mode rehearsal --tag v0.0.0-dryrun \
  --include-owner-alerts > evidence.json
node scripts/release/verify-gate.mjs < evidence.json > gate.json
```

`--include-owner-alerts` is local-only (it refuses to run in Actions) and adds
the owner-only alert lists — Dependabot and secret-scanning — on top of the
hosted `code-scanning` alerts the workflow job collects; without it you see
only what the hosted job sees. The `verify-gate.mjs` step reads that input and
prints the same report shape as the workflow, so the decision is made by the
verifier, not by reading `evidence.json`. Keep this separate from the hosted
`release-gate` artifact: only the workflow run on a merged `main` commit is
the rehearsal evidence.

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
