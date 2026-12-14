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

This project is pre-1.0 and has **not** made a tagged release.

| Version | Supported          |
| ------- | ------------------ |
| latest `main` | :white_check_mark: |
| any tagged release | none yet — see the release process instead |

Only the latest commit on `main` receives security fixes. Historical commits
and forks are not supported.

## Response Expectations

- **Acknowledgment:** within a week of a complete report.
- **Triage:** within two weeks, including a severity assessment and a plan to
  fix or a reason the report is not considered a vulnerability.
- **Fix:** patches are developed on a private branch and merged as soon as
  practical; there is no committed disclosure deadline because the project has
  no release cadence yet.
- **Disclosure:** the advisory is published when the fix is merged; you will be
  credited in the published advisory unless you ask not to be.

## Security Configuration

For guidance on securely deploying and configuring this server (required
environment variables, key material, production hardening) see the operations
documentation in `docs/`.
