# Branch Protection Standard

**Maintainer:** BlackLabsSecurity\
**Document Version:** 1.0\
**Document Type:** Repository Security Standard\
**Applies To:** Secure-Development-Template and adopting repositories

---

## 1. Purpose

This document establishes the branch protection requirements for repositories adopting the Secure Development Baseline.

The objectives are to:

- Protect the approved development baseline.
- Prevent unauthorized changes to protected branches.
- Preserve repository history.
- Require controlled pull request workflows.
- Support secure development using OpenAI Codex.
- Preserve repository owner authority.
- Enforce automated validation where available.

## 2. Protected Branch

The repository default branch, normally `main`, represents the approved development baseline.

All development changes must originate from authorized development branches and be submitted through pull requests.

Direct development pushes to the protected branch are prohibited.

## 3. Repository Ownership

The repository owner retains final administrative and merge authority.

| Identity | Authorized responsibility |
|---|---|
| Repository owner | Administration, security configuration and final merge authorization |
| Development agents | Authorized development, testing and pull request preparation |
| Trusted contributors | Authorized development activities |
| External contributors | Fork-based contributions and pull requests |
| Public visitors | Read-only access to public repository contents |

Development agents must not receive unnecessary administrative permissions or branch protection bypass privileges.

## 4. Primary Branch Protection Ruleset

The required primary ruleset is:

`Protect-Main-Branch`

### General Configuration

| Setting | Required configuration |
|---|---|
| Enforcement status | Active |
| Target branches | Default branch |
| Bypass list | Empty |
| Restrict deletions | Enabled |
| Block force pushes | Enabled |
| Require pull request before merging | Enabled |
| Require conversation resolution | Enabled |
| Allowed merge methods | Squash only |

### Pull Request Approval Configuration

For a single-maintainer repository:

| Setting | Initial configuration |
|---|---|
| Required approving reviews | 0 |
| Dismiss stale approvals | Disabled initially |
| Require Code Owner approval | Disabled initially |
| Require approval of most recent reviewable push | Disabled initially |

These initial settings avoid blocking a single maintainer from merging a pull request created using their own identity.

GitHub does not permit pull request authors to satisfy required approval by approving their own pull requests.

A separate authorized reviewer or appropriately separated development identity may allow stronger approval requirements.

### Additional Rules

The following rules should be evaluated before activation:

- Require signed commits.
- Require linear history.
- Require successful deployments.
- Require status checks.
- Restrict branch updates.

Do not activate requirements that the repository's development workflow cannot satisfy.

## 5. Owner-Controlled Merging

The repository owner must inspect and authorize changes before they are merged into the protected baseline.

Requiring pull requests alone does not guarantee that only the owner can merge changes.

CODEOWNERS identifies eligible code owners but does not independently enforce owner-only merging.

AGENTS.md establishes development instructions but is not a technical access-control mechanism.

### 5.1 Independent Merge Restriction Ruleset

The secondary branch protection ruleset is:

`Owner-Only-Merge`

| Setting | Required configuration |
|---|---|
| Enforcement status | Active |
| Target branches | Default branch |
| Restrict updates | Enabled |
| Authorized bypass actor | Individual repository owner |
| Master template owner | @blacklabssecurity |
| Bypass mode | Always allow |
| Additional bypass actors | None |
| Other branch rules | Disabled within this ruleset |

The Always allow bypass applies exclusively to the secondary Owner-Only-Merge ruleset.

The primary Protect-Main-Branch ruleset must remain independently active with an empty bypass list.

The repository owner may be required to explicitly select the GitHub ruleset bypass option when merging a compliant pull request.

This authorization is intended to satisfy the secondary branch update restriction without exempting the owner from the independent primary security requirements.

The repository owner must not use the bypass option to circumvent failed or missing mandatory security checks.

Controlled negative testing demonstrated that a failed required baseline validation check prevented merging and made the owner bypass option unavailable through the GitHub pull request interface.

Additional effective-permission testing is required before technical owner-only merge enforcement can be considered fully validated for development integrations.

### 5.2 Independent Security Enforcement

The primary Protect-Main-Branch ruleset must remain independently active.

The primary ruleset must not grant the repository owner or development agents an exemption from its required security controls.

The individual-owner bypass applies only to the Owner-Only-Merge ruleset.

The intended configuration requires the authorized owner to satisfy all applicable primary branch protection requirements before merging changes.

### 5.3 Development Agent Restrictions

AI development agents, automated workflows, Dependabot and other development integrations must not receive independent merge bypass privileges.

Development agents may create authorized development branches and prepare pull requests.

Final merging is reserved for the authorized repository owner.

### 5.4 Identity Separation Limitations

An individual-user bypass does not independently distinguish between a human owner and an integration exercising that owner's effective authorization.

Codex and other development integrations must have their effective permissions independently reviewed and tested.

Development integrations must authenticate as a separate non-admin identity with no protected-branch bypass. The owner must keep owner credentials and owner-authorized connections outside the development environment and use a separate owner session for compliant merges. Verify connector permissions independently of runtime network restrictions.

Technical owner-only merge enforcement must not be declared fully validated until authorized and unauthorized merge behavior has been demonstrated. Use the [sandbox validation record](SECURITY-VALIDATION.md) for the observed outcomes and evidence limits.

Administrative authority to modify repository settings remains a separate security consideration.

### 5.5 Template Deployment

Repositories adopting this baseline must replace the master template owner identity with their own authorized repository owner.

Imported rulesets must be inspected for repository-specific bypass actors before activation.

Where individual-user bypass is unavailable, an appropriate alternative authorization model must be evaluated and documented.

### 5.6 Validation Requirements

The repository owner must verify that:

- Authorized owner merges remain possible.
- Failed required checks continue to prevent merging.
- Direct pushes to the protected baseline remain prohibited.
- Non-authorized development identities cannot independently merge compliant pull requests.
- Development integrations retain only the permissions necessary for their authorized responsibilities.

Any unavailable or unverified control must be documented as a limitation.

## 6. Required Status Checks

Automated checks should be established before they are made mandatory.

The implementation procedure is:

1. Create an appropriate GitHub Actions workflow.
2. Execute the workflow successfully.
3. Identify the actual status check names.
4. Configure those checks in the primary branch protection ruleset.
5. Confirm the checks execute for proposed changes.
6. Verify that failed or missing checks prevent unauthorized merging.

Required checks must remain appropriate to the repository's language, architecture and security requirements.

Application-specific repositories should establish additional validation for testing, building, linting and security analysis.

## 7. Development Branches

Development work must use dedicated branches.

Approved naming conventions include:

- feature/
- bugfix/
- security/
- documentation/
- maintenance/
- hotfix/

The primary ruleset should target the default branch without unnecessarily restricting authorized development branch creation or updates.

## 8. GitHub Repository Configuration

The repository administrator is responsible for:

1. Opening repository Settings.
2. Navigating to Rules and Rulesets.
3. Creating or importing the required branch rulesets.
4. Confirming the correct target branches.
5. Reviewing bypass permissions.
6. Activating the applicable controls.
7. Testing enforcement.
8. Recording any exceptions or limitations.

Repository settings must not be modified by development agents without explicit owner authorization.

## 9. GitHub Actions Permissions

GitHub Actions should use read-only repository permissions by default.

Additional permissions must be granted only to individual workflows where required and justified.

Automatic pull request approval by GitHub Actions should remain disabled unless explicitly authorized.

Workflow actions should be pinned to full-length commit SHAs.

Changes to GitHub Actions permissions must receive owner review.

## 10. Template Deployment

Creating a repository from the Secure-Development-Template copies repository files but does not automatically establish all repository security settings.

Each adopting repository must independently:

- Verify repository ownership and access.
- Configure or import branch protection rulesets.
- Update CODEOWNERS for the appropriate owner.
- Configure GitHub Actions permissions.
- Enable applicable security features.
- Establish required status checks.
- Verify development agent permissions.
- Test security enforcement.

Imported rulesets must be reviewed for repository-specific actors, targets and status checks.

A repository must not be considered compliant solely because it contains the baseline documentation.

## 11. Validation Requirements

The following controls must be verified using safe, controlled testing.

| Validation | Expected result |
|---|---|
| Direct push to protected branch | Rejected |
| Force-push to protected branch | Rejected |
| Deletion of protected branch | Rejected |
| Authorized development branch creation | Allowed |
| Authorized development branch updates | Allowed |
| Pull request creation | Allowed |
| Merge with failed required checks | Rejected |
| Merge with unresolved required conversations | Rejected |
| Unauthorized merge | Rejected where technical owner separation is implemented |
| Authorized compliant merge | Allowed |

Potentially destructive testing must be performed against a disposable validation repository or test branch with equivalent protections.

Do not attempt destructive operations against the production baseline.

Testing must distinguish between administrator permissions and development agent permissions.

## 12. Exceptions and Limitations

GitHub security capabilities may vary according to repository visibility, subscription and authorization configuration.

Unavailable controls must be documented.

Security requirements must not be silently disabled to facilitate development.

A documented procedural control must not be represented as equivalent to a technically enforced restriction.

All exceptions require repository owner review.

## 13. Maintenance

This standard must be reviewed when:

- Repository ownership changes.
- Development agent permissions change.
- GitHub security capabilities change.
- New required status checks are introduced.
- Security incidents occur.
- Repository visibility or subscription changes.

The repository owner retains final authority over modifications to this standard.

---

**Maintained by:** BlackLabsSecurity\
**Document:** BRANCH-PROTECTION.md\
**Version:** 1.0
