# Contributing Guidelines

Thank you for contributing to this project.

This repository follows a security-first development approach. All contributors, including AI-assisted development tools such as OpenAI Codex, must follow the standards outlined in this document.

## 1. Development Principles

All contributions must prioritize:

- Security and reliability.
- Maintainability and readability.
- Minimal and justified dependencies.
- Appropriate testing and validation.
- Clear documentation.
- Preservation of existing functionality.

Security must not be sacrificed for development convenience.

## 2. Repository Ownership and Authority

The repository owner retains ultimate authority over:

- Repository administration.
- Security policies.
- Branch protection and rulesets.
- Pull request approval and merging.
- Release authorization.
- Project direction.

Contributors and AI development agents must not modify repository governance or security controls without explicit authorization from the repository owner.

## 3. Branching Strategy

All development work must take place on dedicated feature or maintenance branches.

Recommended naming conventions:

- `feature/` — New functionality.
- `bugfix/` — Defect corrections.
- `security/` — Security improvements.
- `documentation/` — Documentation changes.
- `maintenance/` — Maintenance and dependency updates.
- `hotfix/` — Urgent corrections.

Direct development pushes to `main` are prohibited.

The `main` branch represents the approved project baseline.

## 4. Development Workflow

Contributors must follow this workflow:

1. Start from the latest approved `main` branch.
2. Create an appropriately named development branch.
3. Implement the proposed changes.
4. Perform relevant testing and validation.
5. Review the changes for security and compatibility.
6. Commit changes with descriptive commit messages.
7. Open a pull request targeting `main`.
8. Address review comments and automated findings.
9. Obtain required approvals and satisfy repository rules.
10. Merge only through the authorized GitHub pull request process.

The repository owner retains final merge authority.

## 5. Pull Request Requirements

Every pull request must:

- Clearly describe its purpose.
- Identify affected files and functionality.
- Explain significant implementation decisions.
- Document relevant security implications.
- Identify testing performed.
- Disclose new or modified dependencies.
- Identify any known limitations or outstanding issues.

Pull requests must not be merged with unresolved security concerns.

## 6. Security Requirements

All contributors must follow the repository's `SECURITY.md` vulnerability reporting policy.

The following practices are mandatory:

- Never commit passwords, API keys, access tokens, private keys, or other credentials.
- Never disable security controls to bypass development restrictions.
- Validate untrusted inputs.
- Apply secure coding practices.
- Avoid unnecessary permissions and privileges.
- Review external dependencies before introducing them.
- Address identified security vulnerabilities appropriately.
- Avoid exposing sensitive information in logs, documentation, or error messages.

Suspected vulnerabilities must be reported through the established private vulnerability reporting process.

Do not publicly disclose exploitable vulnerabilities before following the security reporting policy.

## 7. Dependency Management

New dependencies must have a documented justification.

Contributors should:

- Prefer maintained and reputable packages.
- Review package provenance and security history.
- Avoid unnecessary dependency additions.
- Monitor Dependabot alerts.
- Address known vulnerabilities.
- Keep dependency versions appropriately maintained.

Automated dependency updates must be reviewed before merging.

Dependabot proposes weekly updates for GitHub Actions and pip. Keep Actions
pinned to full commit SHAs. For pip, preserve exact pins in
`requirements-lock.txt` and `requirements-ci-lock.txt`. Review proposed pins
against the declared Python 3.11 minimum and verify the locked install and
application suite on the Linux CI interpreter, Python 3.12.14. A CI pass on
3.12 alone does not establish compatibility with 3.11.

Automatically dismissed Dependabot alerts must not be interpreted as proof that a dependency is vulnerability-free.

Keep real scan output, captures, and session data outside the checkout or in
the ignored `sessions/` directory. Use synthetic data for tracked fixtures.
Review staged files before committing, especially exported XML, JSON, and
text copied outside session directories. Ignore rules do not protect files
that are already tracked or force-added.

## 8. Testing and Validation

Contributors must perform appropriate validation before submitting changes.

Depending on the affected functionality, this may include:

- Unit testing.
- Integration testing.
- Functional testing.
- Static analysis.
- CodeQL analysis.
- Dependency vulnerability checks.
- Build verification.
- Regression testing.

Testing requirements should be appropriate to the scope and risk of the changes.

Do not claim that testing has passed unless it has actually been executed successfully.

## 9. AI-Assisted Development

AI development tools, including OpenAI Codex, are permitted to assist with development.

AI-assisted contributors must:

- Follow `AGENTS.md` and all repository governance documents.
- Work exclusively on authorized development branches.
- Never independently modify or bypass repository security controls.
- Never commit secrets or credentials.
- Avoid introducing unnecessary dependencies.
- Explain significant code changes.
- Identify assumptions and limitations.
- Report tests actually performed and their results.
- Open pull requests for human review.

AI-generated changes must be treated as proposed contributions, not automatically trusted code.

The repository owner retains responsibility for reviewing and authorizing changes before they become part of `main`.

## 10. Documentation Requirements

Changes affecting functionality, configuration, security, installation, or operation must include appropriate documentation updates.

Documentation should be accurate, understandable, and consistent with the implemented functionality.

Do not document functionality that has not been implemented or verified.

## 11. Prohibited Practices

The following practices are prohibited without explicit repository owner authorization:

- Directly modifying protected baseline branches.
- Force-pushing protected branches.
- Deleting protected branches.
- Disabling security scanning or validation to facilitate merging.
- Introducing hardcoded credentials.
- Circumventing pull request requirements.
- Merging unreviewed changes outside the authorized process.
- Misrepresenting test results or security validation.

## 12. Final Contribution Standard

Every contribution must be reviewed for correctness, maintainability, and security.

The objective is to maintain a controlled development environment in which contributors and AI-assisted tools can efficiently develop and improve the project while preserving repository ownership and security.

**The repository owner has final authority over all changes merged into the main development baseline.**
