# SDB-006E — Security validation

The target was `blacklabssecurity/Secure-Development-Template`. The
authenticated GitHub login was verified as `blacklabssecurity-dev`
(account ID `364151491`). The branch started from template `main` at
`58820eed31a88e04ec82b973e9053b147d200323`.

## Sandbox evidence

### Reported test activity

- **Sandbox PR #1.** SDB-006D-05 reports that Codex merged the pull
  request via the owner-linked GitHub connector. The successful merge
  showed that the owner-linked connection could exercise the owner's
  merge authority, so the setup failed to isolate that authority.
- **Sandbox PR #2.** With the separate `blacklabssecurity-dev` identity,
  the sandbox test reported HTTP 405 for the developer's merge attempt
  and HTTP 409 for the developer's direct update attempt to `main`.
  The human owner then manually merged the PR.

### GitHub corroboration

GitHub attributes both merges to `blacklabssecurity`. That attribution
identifies the GitHub account for each merge. The reported test activity
identifies who initiated each merge and how. GitHub attributes PR #1 to
`blacklabssecurity` and PR #2 to `blacklabssecurity-dev` as their
respective authors. The required baseline check passed for the PR #2 head.
[Sandbox PR #1](https://github.com/blacklabssecurity/Secure-Development-Sandbox/pull/1) · [Sandbox PR #2](https://github.com/blacklabssecurity/Secure-Development-Sandbox/pull/2) · [Baseline check](https://github.com/blacklabssecurity/Secure-Development-Sandbox/actions/runs/46976542610/job/143805515461)

The PR records do not include the raw HTTP 405 and 409 responses.
Read-only inspection showed an active update restriction and separate
pull-request and required status-check rules on sandbox `main`.
[Sandbox branch rules](https://github.com/blacklabssecurity/Secure-Development-Sandbox/rules)

## Scope and limitations

The HTTP outcomes apply to the tested sandbox operations and identities.
HTTP status codes alone cannot identify the rejecting rule. SDB-006E
used read-only inspection of sandbox evidence. Live merge and direct
update attempts were outside the scope of this task.

Verify connector authorization independently of runtime network
restrictions. Sandbox PR #1 reports successful connector publication
after Git HTTPS returned a proxy 403. Network egress policy governs the
development shell, while GitHub evaluates connector actions using the
connector's effective identity and permissions.
[Sandbox PR #1](https://github.com/blacklabssecurity/Secure-Development-Sandbox/pull/1)

The local baseline validator checks tracked repository files, configuration
and whitespace. Effective GitHub authorization, bypass eligibility,
required-review enforcement, hosted checks and administrative settings
require separate verification. Sandbox results apply to the tested
configuration. Repositories adopting the template need their own
verification of effective permissions and protections.
