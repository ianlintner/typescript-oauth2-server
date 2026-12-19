# Security Policy

## Reporting a Vulnerability

Please do **not** open a public issue for security vulnerabilities.

Report vulnerabilities privately through GitHub Security Advisories:

1. Open the [Security](https://github.com/ianlintner/typescript-oauth2-server/security) tab of this repository.
2. Select **Report a vulnerability** and describe the issue in the draft advisory.
3. Include, where possible: the affected component(s), a description of the
   vulnerability, steps to reproduce, and any suggested remediation.

The maintainer will acknowledge the advisory, work with you to understand and
triage the report, and coordinate a fix and disclosure. Please keep the details
confidential until the advisory is published.

This repository has no public security email address and does not offer a bug
bounty. Third-party findings are welcome and will be credited in the advisory
at the reporter's discretion.

## Supported Versions

This project is pre-1.0 and has **no tagged release**. The only supported
target is the current commit on `main`.

| Target | Status |
| ------ | ------ |
| latest `main` | Supported; security fixes land here first |
| tagged releases | None exist yet |
| planned `1.0.x` line | Not started; begins only after Ian cuts a tagged `v1.0.0` release |

Once a tagged `v1.0.0` release exists and the owner approves a support window,
security fixes for the `1.0.x` line will be backported as needed. Until then,
do not assume any commit, fork or binary other than current `main` receives
fixes. Upgrade by moving to a reviewed `main` commit; see
[release and upgrade notes](docs/release.md) for the tag-first release process
and [deployment and migration guidance](docs/operations.md) for safe upgrades.

## Response Expectations

- **Acknowledgment:** within a week of a complete report.
- **Triage:** within two weeks, including a severity assessment and a plan to
  fix or a reason the report is not considered a vulnerability.
- **Fix:** patches are developed on a private branch and merged as soon as
  practical; there is no committed disclosure deadline because the project has
  no release cadence yet.
- **Disclosure:** the advisory is published when the fix is merged; you will be
  credited in the published advisory unless you ask not to be.

## Deployment and artifact security

For required environment variables, signing-key handling, non-root container
deployment, probes and forward-only database migrations, see
[docs/operations.md](docs/operations.md). For verifying signed container
digests, SPDX SBOMs and SLSA provenance once tagged releases exist, see
[docs/release.md](docs/release.md). No release artifacts exist to verify today.
