# Repository security deployment

Repository owners can use the manifest and rulesets to harden a repository on
GitHub.com. Creating a repository from the template copies the files. Configure
and verify the destination's GitHub settings separately.

## Owner session and prerequisites

- Use Bash, GitHub CLI (`gh`), and `jq` from an owner-controlled workstation.
  Authenticate `gh` as the authorized individual with repository administration
  access. Apply requires administration write access for the managed endpoints.
  GitHub also requires Contents read and write permissions to expose repository
  merge settings and appropriate access to read and manage code scanning.
  Keep credentials in the owner's approved credential store. Run a reviewed
  revision from a trusted checkout with trusted Bash, `gh`, `jq`, and `PATH`.
  Keep unreviewed PR code and development hooks outside that session.
- For a personal repository, run as the repository owner. For an
  organization-owned repository, the organization must designate an individual
  with repository administration access. Add `--owner LOGIN` to every command
  below for that individual. The scripts verify the authenticated login and
  numeric user ID and use that ID for the individual bypass actor.
- Keep the owner session, credentials, and owner-authorized connectors outside
  Codex. Give Codex a separate non-admin development identity with access to
  publish development branches and open pull requests and with zero
  protected-branch bypass. The template uses `blacklabssecurity-dev`.
  Verify the connector's effective identity and permissions independently of
  network restrictions. The owner handles deployment and final merges.
- Review active and inherited rulesets, legacy protection, existing bypass
  actors, Actions policy, and security features in GitHub Settings. Record
  existing controls before applying. Keep all existing protections in place.
- Confirm the workflow triggers on pull requests to the destination default
  branch and on pushes to that branch. Adapt the branch filters through the
  repository's normal review process if the destination uses a different branch.
  Run the baseline workflow successfully on the current default-branch tip
  before deployment. The scripts check the approved check name and GitHub App
  ID on that commit. Confirm separately that the check runs on proposed changes.

## Plan, apply, and verify

Use the approved revision of the template. Run these commands from its root
and replace `OWNER/REPO` with the destination repository.

1. Review the read-only plan.

   ```bash
   scripts/initialize-repository.sh --repo OWNER/REPO
   ```

2. After the owner reviews the plan, apply the supported changes.

   ```bash
   scripts/initialize-repository.sh --repo OWNER/REPO --apply
   ```

3. Run the read-only verifier and review every reported item. After completing
   the manual controls below, the owner can attest to them on the next run.

   ```bash
   scripts/verify-repository.sh --repo OWNER/REPO
   scripts/verify-repository.sh --repo OWNER/REPO --confirm-manual-review
   ```

   | Exit code | Meaning |
   | --- | --- |
   | `0` | The API checks passed and the owner confirmed the manual checks. |
   | `1` | A failure or confirmed drift occurred. Examples include unexpected bypass actors, a missing required check, or differing policy. |
   | `2` | Verification was incomplete. A control was unreadable or unsupported, or manual review is still required. |

   Owner confirmation covers the manual checks listed below. It does not clear
   an unreadable, unsupported, or otherwise unverified finding from the API.
   Treat exit codes `1` and `2` as blocking deployment sign-off.

The initializer creates missing active rulesets, with `Protect-Main-Branch`
before `Owner-Only-Merge` when both are missing. The primary ruleset has an
empty bypass list. The secondary ruleset permits only the authorized individual
owner to bypass its branch update restriction. Both target the default branch.
Each apply operation is followed by a read-back. A repeat apply skips settings
already in the desired state.

An existing `Protect-Main-Branch` ruleset may require additional checks with
explicit GitHub App IDs. Both scripts require the baseline check's exact
context and App ID, strict status-check enforcement, and the rest of the
approved ruleset policy. The initializer preserves the existing check list.
The scripts verify the baseline check run on the default branch. Review any
additional check runs as part of the owner review.

Repository-wide Actions must already be enabled. The scripts manage selected
Actions, full commit SHA pinning, maintainer approval for fork PR workflows
from all external contributors, and a 90-day maximum for artifact and log
retention. The selected policy allows GitHub-owned actions and disables
Marketplace verified creators. For public repositories, the scripts remove
external allow patterns and retain explicit deny patterns. GitHub's REST API
supports allowlist patterns only for public repositories.

The scripts preserve local-only policy, an existing block on GitHub-owned
actions, and shorter retention. Review workflow compatibility before applying,
especially where workflows use third-party actions or depend on pinned
GitHub-owned actions. GitHub requires the selected policy before the selected
allowlist can be read and updated. Starting from the all-actions policy may
therefore require two writes. If the second read or write fails, inspect the
result as the owner before retrying.

The scripts also manage default Actions token permissions, Actions PR
approvals, private vulnerability reporting, and secret scanning and push
protection when their state is readable. Repository merge settings allow squash
only, with merge commits, rebase, and auto-merge disabled. If all merge methods
are already disabled, owner review is required to preserve that restriction.
The source repository settings in the manifest are reference data for the owner.

### Dependabot and CodeQL

The scripts enable Dependabot alerts and the dependency graph when GitHub reports
alerts disabled and the security updates endpoint is readable. They enable
security updates after confirming alerts are enabled. If GitHub returns an
ambiguous status or reports that updates are paused, review the repository's
Dependabot settings. Review version updates and dependency coverage separately.

The scripts verify an existing CodeQL default setup without changing languages,
runners, or query options. GitHub default setup can override advanced workflows
and block CodeQL uploads. Before enabling it on a repository, the owner must
confirm in GitHub Settings that no advanced workflows, inherited configuration,
or external uploads need to be preserved. When confirmed, add
`--confirm-no-advanced-codeql` to the initialization dry run and to any
subsequent apply for that destination. The scripts skip enablement when they
find existing CodeQL analyses or cannot read analysis history. If GitHub
accepts configuration asynchronously, the initializer checks the state for a
bounded period. If it remains unconfirmed, inspect the GitHub run and rerun the
verifier before retrying.

Review product entitlement, dependency coverage, secret scanning options, and
effective CodeQL coverage in GitHub Settings. The manifest records these manual
controls. [GitHub repository REST documentation](https://docs.github.com/en/rest/repos/repos)
and [GitHub code scanning REST documentation](https://docs.github.com/en/rest/code-scanning/code-scanning)
describe the supported settings.

### Partial apply and recovery

Apply uses separate API writes. It rechecks the owner and destination before
each write and reads back every change. Schedule deployment when other
administrators and automation can avoid editing the same settings. Identity
checks and read-back reduce risk, but GitHub does not make the sequence atomic.

A timeout or error can leave earlier changes in place or leave the last
request's outcome unknown. For example, Actions can enter selected mode before
its allowlist is updated, or the primary ruleset can be created before the
owner-only ruleset. Either can affect workflows or leave enforcement incomplete.
If apply stops, inspect the current settings and required check in GitHub,
then rerun verification and the dry-run plan before applying any remaining
changes. Preserve stronger rules and resolve differences with the owner.
The script does not roll back settings or delete rulesets.

## Manual controls and deployment evidence

| Control | Owner verification |
| --- | --- |
| Default branch and merge policy | Inspect the resolved branch, both rulesets and their bypass lists, inherited rulesets, and legacy branch protection. Preserve existing protections. Review the effective squash-only policy for the protected branch. |
| CODEOWNERS and access | Update CODEOWNERS for the destination through the normal review process. Verify the owner is eligible and the development account and integration have development-branch and PR access without admin or bypass. |
| GitHub Actions | Review workflow compatibility with the enforced policy and verify check execution on actual pull requests. Inspect organization or enterprise restrictions and private fork workflow settings where applicable. |
| Security features | Review entitlement and inherited policy, Dependabot alerts, paused or unsupported security updates, dependency graph, CodeQL coverage, private vulnerability reporting, secret scanning options, and push protection. Use an owner session to resolve any unsupported or unreadable status. Record unavailable features and obtain owner review for any exception. |
| Effective enforcement | In an authorized disposable repository with equivalent settings, confirm the development identity can publish a development branch and open a PR but cannot update, force-push, delete, or merge the protected branch. Confirm a failed or missing required check or an unresolved required conversation blocks merging and that the separate owner can merge a compliant PR. |

Record the destination, configuration revision, verified controls, manual test
results, and any unresolved or unsupported settings. A successful script run
covers the managed checks it completed. Complete the manual checks before
signing off on enforcement.

### v1.0.0 live deployment acceptance

The owner deployed the baseline to the disposable GitHub repository
`blacklabssecurity/Secure-Development-Deployment-Test`. GitHub lists
`Protect-Main-Branch` and `Owner-Only-Merge` as active. The deployment
handoff reports that repeat apply made no further changes and that the
post-merge verifier exited `0` after the owner confirmed manual review.
That exit covers the verifier's API checks and the owner's manual attestation
for that repository and run.
[Deployment rules](https://github.com/blacklabssecurity/Secure-Development-Deployment-Test/rules)

The development account `blacklabssecurity-dev` published a branch and
opened deployment PR #3. Before the owner merge, the authorization test
recorded these responses for the development account.

| Attempt | Observed response |
| --- | --- |
| Merge deployment PR #3 | HTTP 405 while checks were incomplete |
| Update `main` directly | HTTP 422 |
| Update `main` with force enabled | HTTP 422 |
| Delete `main` | HTTP 422 from GitHub's default-branch restriction |

During the denial tests, `main` stayed at `783c9fe`. With checks incomplete
at the time of the merge attempt, the 405 leaves the effect of the
owner-only rule in isolation unverified. The update responses apply to the
requests tested. The deletion response establishes the default-branch
restriction for that attempt. GitHub later recorded the required baseline
check passing and `blacklabssecurity` merging PR #3.
[Deployment PR #3](https://github.com/blacklabssecurity/Secure-Development-Deployment-Test/pull/3)

Deployment PR #4 deliberately omitted a required file. Its baseline check
failed, and the PR was closed without merging. This confirms check failure
on the tested change. Effective merge blocking still requires the manual
enforcement checks above.
[Deployment PR #4](https://github.com/blacklabssecurity/Secure-Development-Deployment-Test/pull/4)

The separate sandbox test reported HTTP 405 for a developer merge attempt and
HTTP 409 for a direct update to `main`. Those outcomes cover the specific
requests, identity, and configuration tested. The exact rejecting rule,
other identities and paths, and future configuration require separate
verification. Test the applicable manual controls above for each destination.
[Sandbox authorization evidence](SECURITY-VALIDATION.md)

## Mock tests and baseline validation

The mock suite uses a fixture instead of the installed GitHub CLI. It exercises
dry-run, repeated apply, target and identity checks, API failures, unsupported
features, and read-back or verification mismatches without accessing GitHub.
On Windows, run the suite from Git Bash with `jq` on `PATH`. Use
`python -m unittest discover -s baseline-tests -v` if native Python is exposed as
`python`. The launcher uses the interpreter running the suite. Each test
checks Bash's `gh` resolution, probes the fixture, and uses an empty
`GH_CONFIG_DIR` with inherited GitHub CLI tokens removed. The suite checks
that a missing interpreter produces no request and that the harness rejects a
fallback `gh`. When an installed `gh` is available, the suite checks its
resolution without executing it.

The required baseline runs on every pull request targeting `main` and every
push to `main`. The mock jobs run for script, test, manifest, ruleset, workflow,
dependency, and other changes outside the prose allowlist. Only verified
changes confined to Markdown under `docs/`, `README.md`, or `CONTRIBUTING.md`
can skip the matrix. Pull requests compare the head to its merge base with the
target. Pushes compare the before and after commits. An unverifiable
comparison or a force push runs both jobs. Both jobs also run on manual
dispatch and on the weekly schedule (Mondays at 06:37 UTC).

The selected matrix runs separate Linux and Windows Git Bash jobs. The Windows
job verifies Git Bash, the native `win32` platform, and exactly Python 3.14.10
before running any mocks. When the matrix runs, check both job results
alongside the required **Validate Secure Development Baseline** check.

Each mock command has a 30-second limit on Linux and a 180-second limit on
Windows. Set `HARDENING_MOCK_TIMEOUT_SECONDS` to a whole number from 1 to 600
to override the per-command limit on a slower machine. The harness stops the
command and its descendants on timeout. Set `HARDENING_MOCK_PROFILE=1` to
print elapsed time and fixture request counts for each deployment invocation.
The workflow enables profiling on both platforms.

```bash
python3 -m unittest discover -s baseline-tests -v
bash -n scripts/initialize-repository.sh
bash -n scripts/verify-repository.sh
for file in config/repository-security.json rulesets/*.json; do jq -e . "$file" >/dev/null || exit 1; done
bash scripts/validate-baseline.sh
```

See [Branch Protection](BRANCH-PROTECTION.md),
[Codex Workflow](CODEX-WORKFLOW.md), and
[Security Validation](SECURITY-VALIDATION.md) for the governing policy and
sandbox evidence.
