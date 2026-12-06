# Secure Development Baseline adoption

ScAnRoIdS adopted the governance files from [Secure-Development-Template v1.0.1](https://github.com/blacklabssecurity/Secure-Development-Template/tree/3a814a4048d15ccbd17d117451bc23c25e6ee949).

- The application README and release notes retain their existing paths. The upstream overview and release notes are in [SECURE-DEVELOPMENT-BASELINE.md](../SECURE-DEVELOPMENT-BASELINE.md) and [SDB-RELEASE-NOTES.md](SDB-RELEASE-NOTES.md).
- The template's ignore rules supplement the application rules. Governance tests live in `baseline-tests/` so the existing application pytest discovery and fixtures stay intact. The template CI workflow runs governance checks and mocks.
- The root [MIT license](../LICENSE) applies to the baseline material and ScAnRoIdS-owned code. Third-party material remains under its applicable terms and notices. This adoption does not establish ownership or licensing for assets of unverified provenance.
- The manifest and ruleset JSON files describe the upstream baseline and its deployment inputs. Adding them to this branch does not apply GitHub settings or establish enforcement.

## v1.0.2 automation sync

[PR #5](https://github.com/blacklabssecurity/ScAnRoIdS/pull/5) integrated the
[v1.0.2 template commit](https://github.com/blacklabssecurity/Secure-Development-Template/tree/ff6b09837f0914d74b949e4beafae8ac607e887c)
(`ff6b09837f0914d74b949e4beafae8ac607e887c`) into ScAnRoIdS at `b06d73c`.
The initializer and verifier preserve additional source-bound checks while
still requiring the exact baseline check and the rest of the approved ruleset
policy. The regression suite covers preservation and policy drift.

Local validation for the sync recorded **115 application tests passed** and
**30 optional skips** on Linux with Python 3.12.14. The skips comprised 28 offline
libpcap checks and two opt-in Nmap checks. **42 offline hardening tests passed**
with the mock GitHub CLI. The baseline validator passed 78 checks and the
mock-trigger scenarios passed. GitHub reported success on PR #5 for the baseline,
Linux application CI, and both the Linux and Windows Git Bash mock jobs.
[Application CI](https://github.com/blacklabssecurity/ScAnRoIdS/actions/runs/47474753316) ·
[Baseline and mocks](https://github.com/blacklabssecurity/ScAnRoIdS/actions/runs/47474753326)

## Controls verified on December 6, 2026

Read-only GitHub API queries from the development environment verified repository
ID `1179982516`, default branch `main`, and authenticated user
`blacklabssecurity-dev` with read and push permissions and no administration
permission.

- GitHub reported active `Protect-Main-Branch` and `Owner-Only-Merge` rulesets
  and reported that the development identity could never bypass either.
- The effective `main` rules include restricted updates, deletion and
  force-push protection, and a pull request requirement with squash as the
  allowed merge method and review threads required to be resolved.
- The effective rules require **Validate Secure Development Baseline** and
  **Linux application tests and lint**, both bound to GitHub App ID `15368`,
  with strict status checks. Verified prose-only changes still run both checks.
  The baseline workflow skips its hardening mock matrix when Git confirms that
  the diff is confined to its prose allowlist.

The development API response omitted the bypass actor lists. That leaves
owner-only bypass membership and administrative controls outside this review.
Verification used read-only API results and CI evidence. It did not attempt
protected writes or merges, exercise live scans or capture, or perform a
full application compatibility matrix.
