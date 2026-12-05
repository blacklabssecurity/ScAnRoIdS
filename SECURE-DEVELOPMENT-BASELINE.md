# Secure Development Template

Reusable secure development framework for BlackLab Security projects. It
provides GitHub rulesets, an owner-run initializer and verifier, and a
baseline validation workflow for repositories developed with Codex.

## Adopt the template

1. Create a GitHub repository from this template and review the destination's
   settings and CODEOWNERS. GitHub copies the files. The owner configures and
   verifies the destination's settings separately.
2. Use a dedicated non-admin development identity with development-branch and
   pull request access and zero protected-branch bypass. Keep owner access
   outside the development environment.
3. Follow the [deployment guide](docs/DEPLOYMENT-GUIDE.md) to plan, apply, and
   verify the controls from a trusted owner session. The owner reviews and
   merges compliant pull requests.

See the [v1.0.0 release notes](docs/SDB-RELEASE-NOTES.md) for the recorded
validation, live deployment acceptance, and limits of the authorization evidence.
