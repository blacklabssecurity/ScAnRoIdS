# Secure Development Incident Response Plan

**Maintainer:** BlackLabsSecurity\
**Document Version:** 1.0\
**Document Type:** Security Operations Standard\
**Applies To:** Secure-Development-Template and adopting repositories

---

## 1. Purpose

This document establishes the incident response requirements for repositories adopting the Secure Development Baseline.

The objectives are to:

- Identify suspected security incidents.
- Limit unauthorized access and harmful activity.
- Protect repository integrity.
- Preserve relevant incident evidence.
- Protect credentials and sensitive information.
- Investigate the scope and cause of security incidents.
- Remediate identified security weaknesses.
- Restore approved development operations.
- Prevent recurrence through continuous security improvement.

Incident response activities must preserve repository owner authority and follow established security requirements.

## 2. Scope

This incident response plan applies to:

- GitHub repositories.
- Repository administrator accounts.
- Authorized contributors.
- OpenAI Codex and other authorized development agents.
- GitHub applications and integrations.
- Repository access permissions.
- Branch protection and rulesets.
- GitHub Actions workflows.
- Development environments.
- Source code and repository documentation.
- Credentials and secrets.
- Software dependencies.
- Releases and build artifacts.
- Security reporting and monitoring systems.

Application-specific incident response procedures must supplement this plan where necessary.

Incidents involving production systems, regulated information or third-party infrastructure may require additional response procedures.

## 3. Governing Documents

Incident response activities must remain consistent with:

| Document | Purpose |
|---|---|
| `SECURITY.md` | Vulnerability reporting and responsible disclosure |
| `AGENTS.md` | AI development operating instructions |
| `CONTRIBUTING.md` | Contributor responsibilities |
| `docs/BRANCH-PROTECTION.md` | Protected branch requirements |
| `docs/CODEX-WORKFLOW.md` | Authorized AI development lifecycle |
| `docs/SECURITY-ARCHITECTURE.md` | Security architecture and trust boundaries |

This document establishes incident response procedures but does not independently configure monitoring, authentication, security scanning or automated containment mechanisms.

## 4. Incident Response Authority

### 4.1 Repository Owner

The repository owner serves as the primary incident response authority unless an alternate incident response lead has been explicitly designated.

Responsibilities include:

- Assessing reported security incidents.
- Establishing incident severity and response priorities.
- Authorizing containment activities.
- Restricting repository and integration access.
- Authorizing credential revocation and rotation.
- Preserving relevant evidence.
- Coordinating investigation and remediation.
- Approving recovery activities.
- Authorizing the resumption of development.
- Coordinating appropriate disclosure.
- Approving post-incident security improvements.

### 4.2 Authorized Contributors

Authorized contributors must:

- Report suspected security incidents promptly.
- Avoid publicly disclosing sensitive incident details.
- Preserve relevant information.
- Follow authorized containment instructions.
- Avoid unauthorized corrective actions.
- Cooperate with incident investigation and remediation.

### 4.3 AI Development Agents

Authorized AI development agents may assist with:

- Identifying suspected security weaknesses.
- Reviewing repository changes.
- Analyzing available logs and configuration.
- Identifying affected files and dependencies.
- Preparing remediation recommendations.
- Implementing explicitly authorized corrective changes.
- Performing authorized validation.

AI development agents must not independently:

- Disable repository security controls.
- Revoke or grant repository access.
- Modify administrative permissions.
- Delete evidence.
- Rewrite protected branch history.
- Rotate production credentials.
- Merge remediation changes.
- Publish incident information.
- Declare an incident resolved.
- Resume suspended development activities.

Incident response authority remains with the repository owner or explicitly designated human incident response lead.

## 5. Incident Identification

A security incident is an actual or suspected event that threatens the confidentiality, integrity or availability of protected repository assets.

Examples include:

- Unauthorized access to a GitHub account.
- Unexpected repository modifications.
- Unauthorized changes to the protected default branch.
- Unauthorized pull request merges.
- Unexpected branch protection changes.
- Unauthorized collaborator access.
- Compromised GitHub applications or integrations.
- Exposed credentials or secrets.
- Malicious GitHub Actions workflows.
- Unexpected privileged workflow execution.
- Compromised software dependencies.
- Unauthorized releases or build artifacts.
- Suspicious Codex activity.
- AI development activity outside authorized scope.
- Malicious instructions embedded in development content.
- Unauthorized disclosure of sensitive information.
- Unexpected removal of security controls.

A security alert does not necessarily establish that an incident has occurred.

Suspected incidents must be evaluated before conclusions are reached.

## 6. Incident Severity Classification

The repository owner must classify incidents according to their potential impact, scope, likelihood of exploitation and urgency.

| Severity | Description | Example |
|---|---|---|
| Critical | Active or suspected compromise requiring immediate containment | Administrator account compromise or active unauthorized repository modification |
| High | Significant security exposure with substantial potential impact | Exposed privileged credentials or malicious workflow execution |
| Moderate | Confirmed or suspected weakness requiring prioritized investigation | Vulnerable dependency without confirmed exploitation |
| Low | Limited security impact or configuration weakness | Noncritical governance or configuration discrepancy |
| Informational | Security observation without confirmed compromise | Suspicious activity that requires further review |

Severity may change as additional evidence becomes available.

An incident must not be assigned a lower severity solely to avoid containment or remediation activities.

### 6.1 Response Priorities

Critical and high-severity incidents should receive immediate attention when discovered.

Moderate and low-severity incidents should be evaluated and addressed according to their actual risk.

Response expectations must reflect available resources and must not be represented as guaranteed service-level commitments unless such commitments have been formally established.

## 7. Incident Reporting

Suspected security incidents must be reported privately through the approved reporting process.

Where available, GitHub Private Vulnerability Reporting should be used for external vulnerability reports.

Reports must not disclose sensitive incident information through public issues, public pull requests or public discussions.

An incident report should include:

- Date and time of discovery.
- Reporting identity or source.
- Affected repository or environment.
- Description of the suspected incident.
- Affected files, commits or configurations.
- Relevant alerts or observations.
- Known or suspected impact.
- Actions already performed.
- Available supporting evidence.
- Recommended immediate containment activities.

Passwords, access tokens, private keys and other real credentials must not be included in incident reports.

If immediate credential revocation is required, it must not be delayed solely to complete incident documentation.

## 8. Incident Response Lifecycle

The incident response lifecycle consists of the following stages:

```text
Preparation
     |
     v
Identification
     |
     v
Containment
     |
     v
Investigation
     |
     v
Remediation
     |
     v
Recovery
     |
     v
Lessons Learned
```

Activities may overlap or repeat as additional evidence becomes available.

The response process must prioritize limiting ongoing harm while preserving evidence where practical.

## 9. Stage 1 — Preparation

Before an incident occurs, the repository owner should establish appropriate preventive and detective controls.

Preparation activities include:

- Maintaining strong account authentication.
- Reviewing repository access permissions.
- Reviewing authorized GitHub applications.
- Configuring applicable branch protections.
- Restricting workflow permissions.
- Enabling available security scanning features.
- Enabling private vulnerability reporting where supported.
- Establishing approved development procedures.
- Maintaining documented security configurations.
- Maintaining appropriate repository backups.
- Establishing credential revocation and rotation procedures.
- Identifying trusted recovery mechanisms.
- Reviewing incident response procedures periodically.

Recovery information and confidential administrative details must be maintained securely outside public repository documentation.

Repository backups containing sensitive information must be protected against unauthorized access.

## 10. Stage 2 — Identification and Initial Assessment

When a suspected incident is discovered, the repository owner should:

1. Record the initial discovery time and reporting source.
2. Identify affected repositories and systems.
3. Determine whether harmful activity is ongoing.
4. Identify potentially affected credentials.
5. Review relevant repository activity.
6. Review recent commits and pull requests.
7. Review relevant workflow executions.
8. Review applicable security alerts.
9. Review available account and integration activity.
10. Establish an initial incident severity.
11. Determine whether immediate containment is required.

Initial findings must distinguish between confirmed facts, suspected activity and unverified assumptions.

The absence of an automated security alert does not establish that an incident has not occurred.

## 11. Stage 3 — Containment

Containment activities are intended to limit ongoing harm and prevent further unauthorized activity.

Depending on the incident, authorized containment activities may include:

- Suspending active Codex development tasks.
- Restricting or revoking GitHub application access.
- Removing unauthorized collaborators.
- Revoking compromised access tokens.
- Revoking or rotating exposed credentials.
- Securing compromised administrator accounts.
- Cancelling suspicious workflow executions.
- Temporarily disabling affected workflows.
- Suspending release or deployment activities.
- Restricting development operations.
- Reviewing and restoring unexpectedly modified rulesets.
- Closing or restricting suspicious pull requests.
- Isolating affected development environments.

Containment activities must be appropriate to the incident and must be documented.

Repository protections must not be unnecessarily weakened during containment.

If a temporary change to an existing security control is unavoidable, the repository owner must document the reason, associated risk, compensating controls and restoration requirements.

## 12. Stage 4 — Investigation and Evidence Preservation

Investigation activities must establish the incident scope, affected assets and underlying cause.

### 12.1 Evidence Sources

Relevant evidence may include:

- Git commit identifiers.
- Branch references.
- Pull request records.
- Pull request reviews and comments.
- Repository activity records.
- Available account security logs.
- GitHub Actions workflow identifiers.
- Workflow execution logs.
- Security alerts.
- Dependency alerts.
- GitHub application permission information.
- Repository ruleset configurations.
- Development environment records.
- Codex task reports.
- Relevant configuration snapshots.
- Release and artifact identifiers.

Evidence availability may vary according to repository type, subscription, retention settings and integration capabilities.

### 12.2 Evidence Handling

Incident evidence should be:

- Collected only from authorized sources.
- Associated with the relevant incident identifier.
- Timestamped where practical.
- Stored in an appropriately protected location.
- Preserved without unnecessary modification.
- Accessible only to authorized individuals.
- Retained according to applicable requirements.
- Reviewed for sensitive information before external sharing.

Where appropriate, evidence exports may be hashed to support integrity verification.

Do not store sensitive investigation material in a public repository.

Evidence preservation must not unnecessarily delay urgent containment.

### 12.3 Investigation Objectives

The investigation should determine:

- What occurred.
- When the incident was discovered.
- When the activity may have begun.
- Which identities or integrations were involved.
- Which assets were affected.
- Whether credentials were exposed.
- Whether unauthorized changes occurred.
- Whether repository protections were modified.
- Whether affected software or artifacts were distributed.
- Whether other repositories may be affected.
- Which security controls failed or were unavailable.
- Whether the activity remains ongoing.

Unverified findings must be identified as such.

## 13. Stage 5 — Remediation

Remediation activities address the identified threat and underlying security weaknesses.

Authorized remediation may include:

- Revoking compromised credentials.
- Rotating affected secrets.
- Removing unauthorized access.
- Correcting repository permissions.
- Restoring approved branch protection configuration.
- Reverting unauthorized changes through the approved pull request workflow.
- Removing malicious code or workflows.
- Updating vulnerable dependencies.
- Correcting insecure configurations.
- Rebuilding affected development environments.
- Rebuilding affected release artifacts.
- Strengthening affected security controls.
- Updating governance documentation.

Remediation changes must be reviewed and validated.

The repository owner retains authority over remediation merges and administrative changes.

Security incidents do not automatically authorize development agents to bypass repository protections.

## 14. Stage 6 — Recovery

Recovery activities restore an approved and appropriately validated development environment.

Before resuming normal development, the repository owner should verify:

- Harmful activity has been contained.
- Compromised credentials have been revoked or rotated.
- Unauthorized access has been removed.
- Repository ownership remains correct.
- Branch protection and rulesets are appropriately configured.
- Required security controls are active.
- Unauthorized changes have been addressed.
- Affected workflows have been reviewed.
- Relevant remediation changes have been validated.
- Security scanning results have been reviewed.
- Development environments have been appropriately restored.
- Integration permissions have been reassessed.
- Affected releases and artifacts have been evaluated.

Recovery must not be based solely on the disappearance of an automated security alert.

Development operations must resume only after authorization by the repository owner or designated incident response lead.

Where appropriate, recovery should occur in stages with increased monitoring.

## 15. Stage 7 — Lessons Learned

After containment, remediation and recovery, the repository owner should conduct a post-incident review.

The review should establish:

- Incident summary.
- Root cause, if determined.
- Affected assets.
- Timeline of relevant events.
- Security controls that operated correctly.
- Security controls that failed or were unavailable.
- Effectiveness of containment activities.
- Effectiveness of remediation.
- Recovery validation results.
- Remaining security risks.
- Recommended preventive improvements.

Corrective actions should be assigned an identifiable task reference and tracked until completed.

Lessons learned should inform updates to the Secure Development Baseline.

Sensitive incident details must not be included in publicly distributed documentation unless disclosure has been appropriately reviewed and authorized.

## 16. Incident-Specific Response Procedures

### 16.1 Compromised GitHub Administrator Account

If compromise of the repository owner's account is suspected:

1. Use a trusted device and secure recovery process.
2. Secure the associated email account where necessary.
3. Review and revoke suspicious sessions and credentials.
4. Review authorized applications and integrations.
5. Review account authentication and recovery settings.
6. Review repository ownership and collaborator permissions.
7. Review branch protection and ruleset changes.
8. Review recent repository modifications and merges.
9. Review workflow activity and affected credentials.
10. Contact GitHub Support if account access or ownership cannot be recovered through authorized means.
11. Restore and validate approved repository security configuration.

Branch protection alone must not be assumed sufficient against a compromised administrator account.

### 16.2 Exposed Credentials or Secrets

If a credential is exposed:

1. Treat the credential as potentially compromised.
2. Revoke or rotate it promptly through its issuing service.
3. Identify the permissions and resources associated with the credential.
4. Review available evidence of unauthorized use.
5. Identify where the credential was exposed.
6. Remove the credential from active files and configurations.
7. Replace it using an approved secret-management mechanism.
8. Evaluate exposure through Git history, logs, artifacts, forks and cached copies.
9. Evaluate whether additional credentials require rotation.
10. Review the effectiveness of secret scanning and push protection.

Deleting a credential from the latest commit does not revoke the credential.

Deleting a file does not necessarily remove its contents from repository history or distributed copies.

Credential revocation or rotation is the primary response to credential exposure.

### 16.3 Unauthorized Repository Modification

If an unauthorized repository change is identified:

1. Identify the affected repository and branch.
2. Record relevant commit identifiers.
3. Preserve relevant pull request and activity records.
4. Identify the account or integration associated with the change.
5. Restrict suspected unauthorized access.
6. Review branch protection and bypass configuration.
7. Determine whether other branches or repositories were affected.
8. Prepare an authorized corrective change.
9. Review and validate the remediation.
10. Restore the approved baseline through the authorized merge process.

Reverting unauthorized changes is preferred over rewriting protected branch history during routine recovery.

### 16.4 Compromised Codex or AI Development Integration

If suspicious development agent activity occurs:

1. Stop affected development tasks.
2. Restrict or revoke integration access where appropriate.
3. Preserve relevant task identifiers and implementation reports.
4. Review authorized repository access.
5. Review effective integration permissions.
6. Review affected development branches.
7. Review open and recently merged pull requests.
8. Review repository administrative changes.
9. Review environment setup scripts and network access.
10. Identify potentially exposed credentials or sensitive information.
11. Revoke or rotate affected credentials where necessary.
12. Evaluate whether untrusted instructions contributed to the incident.
13. Correct affected repository or environment configurations.
14. Revalidate development permissions and merge restrictions.

AI-assisted development must not resume until the repository owner explicitly authorizes recovery.

### 16.5 Malicious or Compromised GitHub Actions Workflow

If suspicious workflow activity is identified:

1. Cancel affected workflow executions.
2. Disable the affected workflow where appropriate.
3. Preserve relevant workflow identifiers and logs.
4. Review the workflow definition and triggering event.
5. Review workflow token permissions.
6. Review referenced third-party actions.
7. Review downloaded scripts and dependencies.
8. Identify potentially exposed secrets.
9. Revoke or rotate affected credentials.
10. Review generated artifacts and releases.
11. Evaluate whether additional workflows or repositories were affected.
12. Prepare and validate corrective changes.
13. Restore workflow operation using approved permissions.

Workflows containing untrusted code must not be re-enabled in privileged execution contexts without appropriate remediation.

### 16.6 Vulnerable or Compromised Dependency

If a dependency presents a significant security risk:

1. Identify the affected dependency and version.
2. Review available vulnerability and provenance information.
3. Determine whether the dependency is present in active builds.
4. Evaluate direct and transitive dependency exposure.
5. Identify potentially affected releases or artifacts.
6. Assess evidence of exploitation or malicious behavior.
7. Select an appropriate remediation.
8. Update, replace or remove the affected dependency.
9. Validate compatibility and security.
10. Review the resulting dependency configuration.
11. Assess whether distributed releases require replacement or notification.

A reported vulnerability does not automatically establish that the repository has been compromised.

The incident response severity should reflect actual exposure and impact.

### 16.7 Unauthorized Changes to Security Controls

If repository security settings have been unexpectedly modified:

1. Preserve available evidence of the configuration change.
2. Identify affected rulesets, permissions or security settings.
3. Identify the associated account or integration where possible.
4. Restrict suspected unauthorized access.
5. Compare the affected configuration against the approved baseline.
6. Restore the approved configuration.
7. Review repository changes made while protections were weakened.
8. Revalidate affected security controls.
9. Review potential exposure in other repositories.
10. Document the incident and corrective actions.

Restoration of configuration alone does not establish that no unauthorized changes occurred during the period of reduced protection.

### 16.8 Compromised Release or Build Artifact

If an unauthorized or compromised release or artifact is identified:

1. Suspend affected distribution or deployment activities.
2. Identify affected release versions and artifact identifiers.
3. Preserve relevant build and release evidence.
4. Identify associated commits and workflow executions.
5. Review release permissions and credentials.
6. Restrict or withdraw affected distribution where appropriate.
7. Evaluate downstream exposure.
8. Revoke or rotate compromised credentials.
9. Correct the underlying security weakness.
10. Rebuild artifacts from a verified and approved source revision.
11. Validate replacement releases.
12. Coordinate appropriate notification to affected users.

Removing a published artifact does not guarantee that previously distributed copies have been removed.

## 17. Repository History and Recovery Restrictions

Protected repository history must not be rewritten as a routine incident response activity.

Exceptional history remediation may be necessary when sensitive information has been committed.

Such activity must:

- Receive explicit repository owner authorization.
- Be evaluated for its impact on repository integrity.
- Preserve relevant incident evidence securely.
- Consider forks, clones and cached copies.
- Consider downstream development and release dependencies.
- Follow appropriate GitHub sensitive-data removal procedures.
- Be coordinated with affected maintainers.
- Include restoration and validation of repository protections.

History rewriting must not be represented as a substitute for revoking exposed credentials.

Development agents must not independently perform destructive history remediation.

## 18. Incident Communication and Disclosure

Incident communication must be accurate, appropriate and limited to authorized recipients.

Communications should distinguish between:

- Confirmed findings.
- Suspected activity.
- Potential impact.
- Unverified assumptions.
- Completed containment activities.
- Planned remediation.
- Recovery status.

Public disclosure must be coordinated according to the repository's security policy.

Where incidents affect third parties, downstream users or external services, the repository owner should evaluate appropriate notification requirements.

Applicable legal, regulatory, contractual and organizational reporting obligations must be evaluated when relevant.

This baseline does not establish universal reporting deadlines or replace applicable incident notification requirements.

Sensitive technical details must not be publicly disclosed before appropriate review.

## 19. Incident Record Template

The following template should be used to document security incidents in an appropriately protected location.

```text
Incident ID:
Incident Title:
Discovery Date and Time:
Reporting Source:
Incident Response Lead:
Affected Repository:
Affected Assets:
Initial Severity:
Current Severity:
Incident Status:

Incident Summary:

Confirmed Findings:

Suspected Activity:

Affected Credentials:

Relevant Commits and Pull Requests:

Relevant Workflows and Integrations:

Evidence References:

Containment Actions:

Investigation Findings:

Root Cause:

Remediation Actions:

Recovery Validation:

Remaining Risks:

Communication and Notification:

Lessons Learned:

Corrective Action References:

Closure Authorization:

Closure Date:
```

Real credentials and unnecessary sensitive information must not be included in incident records.

### 19.1 Incident Status

| Status | Definition |
|---|---|
| Reported | A suspected incident has been identified |
| Under assessment | Initial scope and severity are being evaluated |
| Active | Confirmed or credible harmful activity requires response |
| Contained | Known ongoing harmful activity has been restricted |
| Remediation in progress | Corrective actions are being implemented |
| Recovery in progress | Approved operations are being restored and validated |
| Resolved | Known incident impact has been addressed |
| Closed | Owner has approved closure and reviewed outstanding actions |
| False positive | Investigation did not establish a security incident |

Incident status must accurately reflect available evidence.

An incident may be reopened if new relevant information becomes available.

## 20. Incident Closure Requirements

Before closing an incident, the repository owner should confirm:

- The incident has been appropriately investigated.
- Relevant evidence has been preserved.
- Containment activities have been documented.
- Identified threats have been addressed.
- Compromised credentials have been revoked or rotated.
- Unauthorized access has been removed.
- Affected repository configurations have been restored.
- Relevant remediation changes have been reviewed.
- Recovery validation has been performed.
- Applicable notifications have been evaluated.
- Remaining risks have been documented.
- Corrective actions have been identified.
- Closure has been explicitly authorized.

Unresolved corrective actions must remain tracked after incident closure.

Closure does not establish that all future security risk has been eliminated.

## 21. Incident Response Testing

Incident response procedures should be tested periodically using safe and controlled exercises.

Exercises may include:

- Simulated credential exposure.
- Simulated unauthorized repository access.
- Simulated branch protection modification.
- Simulated suspicious Codex activity.
- Simulated vulnerable dependency notifications.
- Simulated malicious workflow alerts.
- Simulated compromised release artifacts.
- Repository recovery tabletop exercises.

Exercises must not:

- Introduce real credentials into source control.
- Deliberately compromise production systems.
- Unnecessarily weaken live repository protections.
- Perform destructive operations against approved baselines.
- Expose unrelated systems or accounts.

Potentially destructive recovery testing must use a disposable validation repository or appropriately isolated environment.

Exercise results should be documented and used to improve incident response procedures.

## 22. Template Deployment Requirements

Repositories adopting this template must adapt incident response procedures to their specific operational environment.

Deployment activities should include:

- Identifying the repository owner.
- Establishing an incident response authority.
- Establishing private security reporting mechanisms.
- Reviewing available monitoring and evidence sources.
- Identifying approved credential revocation procedures.
- Identifying application-specific security risks.
- Establishing appropriate backup and recovery procedures.
- Identifying relevant third-party dependencies and services.
- Reviewing applicable notification obligations.
- Establishing incident response testing procedures.

Copying this document into a repository does not establish operational incident response capabilities.

The necessary access, reporting, monitoring and recovery mechanisms must be independently configured and verified.

## 23. Plan Maintenance

This incident response plan must be reviewed when:

- Repository ownership changes.
- Development integration permissions change.
- Repository security architecture changes.
- New privileged workflows are introduced.
- Significant dependencies or external services are introduced.
- New security threats are identified.
- Security incidents occur.
- Incident response exercises identify deficiencies.
- Applicable security or operational requirements change.

Updates must follow the authorized repository pull request and review process.

The repository owner retains final authority over modifications to this incident response plan.

---

**Maintained by:** BlackLabsSecurity\
**Document:** INCIDENT-RESPONSE.md\
**Version:** 1.0
