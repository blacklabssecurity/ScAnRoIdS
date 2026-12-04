# Secure Development Template v1.0.0 release notes

Release publication is pending owner approval.

## Included in v1.0.0

- Reusable default-branch rulesets and a repository security manifest.
- An owner-run initializer with a read-only plan, explicit apply, and
  read-back after writes. Repeated apply skips settings already in the desired
  state. The read-only verifier reports API results and requires owner
  confirmation of manual review for exit `0`.
- A required baseline check and an offline hardening mock suite for Linux
  and Windows Git Bash.

## Validation and deployment

- The offline suite passed **40/40** on Linux and Windows Git Bash with
  native Python 3.10.7. It covers idempotency, including repeat apply against
  fixture state. [Template CI run](https://github.com/blacklabssecurity/Secure-Development-Template/actions/runs/47027270353)
- The baseline validator passed **77/77** standalone checks. Passing a base
  revision adds the committed-change comparison, for **78/78** checks on
  deployment PR #3 according to its validation record.
  [Baseline validation record](VALIDATION-RECORD.md) · [Deployment PR #3](https://github.com/blacklabssecurity/Secure-Development-Deployment-Test/pull/3)
- The owner deployed the controls to the disposable
  `Secure-Development-Deployment-Test` repository. The deployment handoff
  reports a repeat apply with no further changes and post-merge verifier
  exit `0` after manual review. GitHub records `blacklabssecurity-dev` as
  the author of deployment PR #3 and `blacklabssecurity` as the merging
  account. [Deployment guide](DEPLOYMENT-GUIDE.md#v100-live-deployment-acceptance) · [Deployment PR #3](https://github.com/blacklabssecurity/Secure-Development-Deployment-Test/pull/3)

## Authorization evidence

The deployment authorization test for PR #3 recorded HTTP 405 for the
developer's merge attempt while checks were incomplete and HTTP 422 for each
of three attempts against `main`: direct update, force-enabled update, and
deletion. The branch stayed at `783c9fe` during the attempts. GitHub's
default-branch restriction blocked deletion. The merge response leaves the
owner-only rule's effect in isolation unverified. Deployment PR #4 failed
the required baseline check and closed unmerged.
[Deployment evidence](DEPLOYMENT-GUIDE.md#v100-live-deployment-acceptance)

A separate sandbox test reported HTTP 405 on the development identity's
merge attempt and HTTP 409 on its direct update to `main`. The evidence
covers those requests in that sandbox. The rejecting rule and enforcement
for other operations, identities, or repositories require their own
verification. [Sandbox authorization evidence](SECURITY-VALIDATION.md)

## Deferred in v1.0.0

The Windows CI Python upgrade is deferred beyond v1.0.0. The validated
Windows Git Bash configuration uses native Python 3.10.7.

## Post-v1.0.0 CI updates

- The Windows Git Bash job now installs native Python 3.14.10 and verifies
  both the exact interpreter version and the `win32` platform before running
  the offline hardening mocks. [Runtime upgrade PR](https://github.com/blacklabssecurity/Secure-Development-Template/pull/21)
- **Validate Secure Development Baseline** remains required on every pull
  request targeting `main` and every push to `main`. The Linux and Windows
  Git Bash mock jobs run when changes affect scripts, tests, manifests,
  rulesets, workflows, dependencies, or other paths outside the prose allowlist.
  A verified comparison confined to Markdown under `docs/`, `README.md`, or
  `CONTRIBUTING.md` skips both mock jobs. Both jobs run if the comparison
  cannot be verified, on force pushes, on manual dispatch, and on the weekly
  schedule (Mondays at 06:37 UTC). [Selective mock PR](https://github.com/blacklabssecurity/Secure-Development-Template/pull/22)
