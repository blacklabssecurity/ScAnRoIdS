# Secure Development Baseline adoption

ScAnRoIdS adopted the governance files from [Secure-Development-Template v1.0.1](https://github.com/blacklabssecurity/Secure-Development-Template/tree/3a814a4048d15ccbd17d117451bc23c25e6ee949).

- The application README and release notes retain their existing paths. The upstream overview and release notes are in [SECURE-DEVELOPMENT-BASELINE.md](../SECURE-DEVELOPMENT-BASELINE.md) and [SDB-RELEASE-NOTES.md](SDB-RELEASE-NOTES.md).
- The template's ignore rules supplement the application rules. Governance tests live in `baseline-tests/` so the existing application pytest discovery and fixtures stay intact. The template CI workflow runs governance checks and mocks.
- The root [MIT license](../LICENSE) applies to the baseline material and ScAnRoIdS-owned code. Third-party material remains under its applicable terms and notices. This adoption does not establish ownership or licensing for assets of unverified provenance.
- The manifest and ruleset JSON files describe the upstream baseline and its deployment inputs. Adding them to this branch does not apply GitHub settings or establish enforcement.
